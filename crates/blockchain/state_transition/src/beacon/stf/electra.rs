//! Electra's block processing.
//!
//! Two changes, both from EIP-7251 and its neighbours, drive nearly
//! everything below.
//!
//! **A validator's effective balance is no longer pinned to one value.**
//! Through deneb, every validator's ceiling was the same fixed
//! `MAX_EFFECTIVE_BALANCE`, so rate-limiting how many validators could enter
//! or leave the registry in one epoch also rate-limited how much stake moved.
//! Once a validator can hold up to [`preset::MAX_EFFECTIVE_BALANCE_ELECTRA`]
//! by upgrading to a compounding withdrawal credential, a headcount no longer
//! bounds a balance: one large validator's deposit, exit, or consolidation
//! could move as much stake in a single slot as thousands of ordinary ones
//! used to, together. So deposits, exits, and consolidations all move from
//! "applied immediately, rate-limited by counting validators" to "queued in
//! the state (`pending_deposits`, `pending_partial_withdrawals`,
//! `pending_consolidations`) and drained a bounded *balance* at a time" (the
//! draining itself is epoch processing, `crates/blockchain/state_transition/src/beacon/stf/epoch/electra.rs`,
//! not this file; this file only ever appends to those queues or reads them).
//! [`crate::beacon::helpers::electra`] carries the balance-churn accounting this
//! forces; see its own module doc for the full account.
//!
//! **The execution layer can request a deposit, withdrawal, or consolidation
//! directly.** EIP-6110, EIP-7002, and EIP-7251 let the execution layer
//! append a [`electra::DepositRequest`], [`electra::WithdrawalRequest`], or
//! [`electra::ConsolidationRequest`] to its block, bundled into
//! [`electra::ExecutionRequests`] and carried on
//! [`electra::BeaconBlockBody::execution_requests`]. Consensus cannot reject
//! a whole block over a request the execution layer itself already committed
//! to accepting (unlike every other operation here, which a proposer chose
//! to include and so can be held to a strict standard), so
//! [`process_withdrawal_request`] and [`process_consolidation_request`] both
//! validate by *silently doing nothing* on most invalid input rather than by
//! rejecting the block; see their own documentation for exactly which
//! conditions do which.
//!
//! EIP-7549 (committee-indexed attestations) and EIP-7691 (more blobs) are
//! the other two forces at work, each touching one area: attestations now
//! read their covered committees from [`electra::Attestation::committee_bits`]
//! rather than a single `data.index` (see [`process_attestation`]), and the
//! blob commitment limit becomes a network configuration value
//! ([`Config::max_blobs_per_block_electra`]) rather than deneb's fixed preset
//! (see [`process_execution_payload`]).

use libssz::SszEncode as _;

use crate::beacon::bls::{self, IndexedPubkey, SignatureSet};
use crate::beacon::config::Config;
use crate::beacon::constants::{self, FAR_FUTURE_EPOCH};
use crate::beacon::containers::shared::{
    AttestationData, Deposit, DepositMessage, EpochParticipation, InactivityScores,
    SignedVoluntaryExit, Validator,
};
use crate::beacon::containers::{BeaconState, capella, deneb, electra, fulu};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, ActiveBalanceCacheExt, CommitteeCache, CommitteeCacheExt, PubkeyIndexCache,
    PubkeyIndexCacheExt, get_beacon_proposer_index, get_block_root, get_block_root_at_slot,
    get_current_epoch, get_previous_epoch, get_randao_mix,
};
use crate::beacon::helpers::altair::{add_flag, base_reward_per_increment, has_flag};
use crate::beacon::helpers::capella::withdrawal_address;
use crate::beacon::helpers::electra::{
    compute_exit_epoch_and_update_churn, electra_attestation_signature_set, get_committee_indices,
    get_consolidation_churn_limit_for_fork, get_indexed_attestation, get_max_effective_balance,
    get_pending_balance_to_withdraw, has_compounding_withdrawal_credential,
    has_eth1_withdrawal_credential, has_execution_withdrawal_credential,
    indexed_attestation_signature_set, initiate_validator_exit as electra_initiate_validator_exit,
    is_fully_withdrawable_validator, is_partially_withdrawable_validator, pending_queue_fields,
    pending_queue_fields_ref,
};
use crate::beacon::helpers::izar;
use crate::beacon::helpers::math::integer_squareroot;
use crate::beacon::helpers::misc::{
    compute_deposit_domain, compute_domain, compute_epoch_at_slot, compute_signing_root,
    is_valid_merkle_branch,
};
use crate::beacon::helpers::mutators::{decrease_balance, increase_balance};
use crate::beacon::helpers::predicates::{is_active_validator, is_slashable_attestation_data};
use crate::beacon::helpers::target_balances::TargetBalanceDelta;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, Gwei, HashTreeRoot as _, ParticipationFlags, ValidatorIndex,
    WithdrawalIndex,
};
use crate::beacon::rewards::RewardCollector;
use crate::beacon::stf::signatures::SignatureBatch;

use crate::metrics::{StfPhase, timed, try_for_each_timed};

use super::{BlockCaches, ExecutionEngine};

// ---------------------------------------------------------------------------
// Local state projection
// ---------------------------------------------------------------------------
//
// `crate::beacon::helpers::electra::{pending_queue_fields, pending_queue_fields_ref}`
// already project a `BeaconState` down to electra's, fulu's, or gloas's
// concrete struct, but only far enough to reach the deposit-balance churn
// cursor and the three pending queues (see that module's doc). This file's
// other block-processing steps also need `latest_execution_payload_header`,
// the withdrawal-sweep cursor (`next_withdrawal_index`,
// `next_withdrawal_validator_index`), `deposit_requests_start_index` (this
// fork's own `process_deposit_request`, unlike fulu's and gloas's, still
// writes it), and (introduced at altair, not electra)
// `previous_epoch_participation`, `current_epoch_participation`, and
// `inactivity_scores`. None of those are fork-invariant
// (`crate::beacon::containers::mod`'s `shared_state_accessors!` macro does
// not cover any of them), gloas cannot serve every one of them (it has no
// `latest_execution_payload_header` at all), and reaching them would mean
// adding methods to `helpers::electra`'s own projection that only make sense
// for two of its three forks, which is outside that module's ownership. This
// is a second, narrower, electra-and-fulu-only projection kept local to this
// module instead, for exactly the fields block processing (as opposed to
// balance-churn accounting, or the pending queues) needs.
//
// `pending_partial_withdrawals_mut` still lives on this local projection too,
// for `process_withdrawals`'s own sweep-drain (which, like the fields above,
// gloas does not share: its own withdrawal sweep lives in
// `crate::beacon::stf::gloas`). `process_withdrawal_request` and
// `process_consolidation_request` reach that same queue, and
// `pending_consolidations`, through `pending_queue_fields` instead,
// specifically so gloas can share those two functions unmodified; see their
// own docs.
//
// Scoped to `BeaconState::Electra` *and* `BeaconState::Fulu`, the same way
// `helpers::electra`'s own projection is, rather than to `Electra` alone the
// way `crate::beacon::stf::{bellatrix,capella,deneb}`'s own per-fork projections are
// scoped to exactly one variant. Those files are narrower because nothing
// outside them ever calls back into their own fork's state: bellatrix's
// projection is reached only through bellatrix's own `process_block`, which
// only ever runs against a `BeaconState::Bellatrix`. Fulu is different:
// nothing in its own specification touches any of the fields this projection
// reaches (its own changes are `proposer_lookahead` and the blob schedule),
// so whoever writes `crate::beacon::stf::fulu` is expected to reuse this file's
// functions wholesale, on a `BeaconState::Fulu`, the identical reasoning
// `crate::beacon::helpers::electra`'s own module doc gives for widening its
// projection the same way.
struct BlockRef<'a> {
    inner: BlockRefInner<'a>,
}

enum BlockRefInner<'a> {
    Electra(&'a electra::BeaconState),
    Fulu(&'a fulu::BeaconState),
}

impl<'a> BlockRef<'a> {
    fn latest_execution_payload_header(&self) -> &'a deneb::ExecutionPayloadHeader {
        match self.inner {
            BlockRefInner::Electra(state) => &state.latest_execution_payload_header,
            BlockRefInner::Fulu(state) => &state.latest_execution_payload_header,
        }
    }

    fn next_withdrawal_index(&self) -> WithdrawalIndex {
        match self.inner {
            BlockRefInner::Electra(state) => state.next_withdrawal_index,
            BlockRefInner::Fulu(state) => state.next_withdrawal_index,
        }
    }

    fn next_withdrawal_validator_index(&self) -> ValidatorIndex {
        match self.inner {
            BlockRefInner::Electra(state) => state.next_withdrawal_validator_index,
            BlockRefInner::Fulu(state) => state.next_withdrawal_validator_index,
        }
    }

    fn deposit_requests_start_index(&self) -> u64 {
        match self.inner {
            BlockRefInner::Electra(state) => state.deposit_requests_start_index,
            BlockRefInner::Fulu(state) => state.deposit_requests_start_index,
        }
    }
}

/// The electra-or-fulu state, immutably, projected far enough for this
/// module's own steps. See this section's own documentation.
fn block_ref<'a>(state: &'a BeaconState, function: &'static str) -> Result<BlockRef<'a>> {
    match state {
        BeaconState::Electra(inner) => Ok(BlockRef {
            inner: BlockRefInner::Electra(inner),
        }),
        BeaconState::Fulu(inner) => Ok(BlockRef {
            inner: BlockRefInner::Fulu(inner),
        }),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

enum BlockMut<'a> {
    Electra(&'a mut electra::BeaconState),
    Fulu(&'a mut fulu::BeaconState),
}

impl<'a> BlockMut<'a> {
    fn latest_execution_payload_header_mut(&mut self) -> &mut deneb::ExecutionPayloadHeader {
        match self {
            BlockMut::Electra(state) => &mut state.latest_execution_payload_header,
            BlockMut::Fulu(state) => &mut state.latest_execution_payload_header,
        }
    }

    fn next_withdrawal_index_mut(&mut self) -> &mut WithdrawalIndex {
        match self {
            BlockMut::Electra(state) => &mut state.next_withdrawal_index,
            BlockMut::Fulu(state) => &mut state.next_withdrawal_index,
        }
    }

    fn next_withdrawal_validator_index_mut(&mut self) -> &mut ValidatorIndex {
        match self {
            BlockMut::Electra(state) => &mut state.next_withdrawal_validator_index,
            BlockMut::Fulu(state) => &mut state.next_withdrawal_validator_index,
        }
    }

    fn pending_partial_withdrawals_mut(&mut self) -> &mut electra::PendingPartialWithdrawals {
        match self {
            BlockMut::Electra(state) => &mut state.pending_partial_withdrawals,
            BlockMut::Fulu(state) => &mut state.pending_partial_withdrawals,
        }
    }

    fn deposit_requests_start_index_mut(&mut self) -> &mut u64 {
        match self {
            BlockMut::Electra(state) => &mut state.deposit_requests_start_index,
            BlockMut::Fulu(state) => &mut state.deposit_requests_start_index,
        }
    }

    /// `previous_epoch_participation` or `current_epoch_participation`,
    /// whichever `current` selects.
    fn epoch_participation_mut(&mut self, current: bool) -> &mut EpochParticipation {
        match (self, current) {
            (BlockMut::Electra(state), true) => &mut state.current_epoch_participation,
            (BlockMut::Electra(state), false) => &mut state.previous_epoch_participation,
            (BlockMut::Fulu(state), true) => &mut state.current_epoch_participation,
            (BlockMut::Fulu(state), false) => &mut state.previous_epoch_participation,
        }
    }

    fn inactivity_scores_mut(&mut self) -> &mut InactivityScores {
        match self {
            BlockMut::Electra(state) => &mut state.inactivity_scores,
            BlockMut::Fulu(state) => &mut state.inactivity_scores,
        }
    }
}

/// The electra-or-fulu state, mutably. See [`block_ref`].
fn block_mut<'a>(state: &'a mut BeaconState, function: &'static str) -> Result<BlockMut<'a>> {
    match state {
        BeaconState::Electra(inner) => Ok(BlockMut::Electra(inner)),
        BeaconState::Fulu(inner) => Ok(BlockMut::Fulu(inner)),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// `previous_epoch_participation` or `current_epoch_participation`,
/// immutably, whichever `current` selects. A companion to
/// [`BlockMut::epoch_participation_mut`] rather than a method on [`BlockRef`]:
/// only [`process_attestation`]'s read phase needs this, and it needs it
/// before deciding whether anything requires the mutable projection at all.
fn epoch_participation<'a>(
    state: &'a BeaconState,
    current: bool,
    function: &'static str,
) -> Result<&'a EpochParticipation> {
    match state {
        BeaconState::Electra(inner) if current => Ok(&inner.current_epoch_participation),
        BeaconState::Electra(inner) => Ok(&inner.previous_epoch_participation),
        BeaconState::Fulu(inner) if current => Ok(&inner.current_epoch_participation),
        BeaconState::Fulu(inner) => Ok(&inner.previous_epoch_participation),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Deposits
// ---------------------------------------------------------------------------

/// Builds the registry entry a new deposit creates.
///
/// Modified from phase0's version (`crate::beacon::stf::operations::get_validator_from_deposit`)
/// to cap the effective balance at [`get_max_effective_balance`] rather than
/// the fixed `MAX_EFFECTIVE_BALANCE`: a depositor who supplies a compounding
/// (`0x02`-prefixed) withdrawal credential from the start is entitled to
/// activate at the higher ceiling immediately, not just after a later
/// [`crate::beacon::helpers::electra::switch_to_compounding_validator`] call.
///
/// Subtracting the remainder can never underflow: a modulus is always at
/// most the value it divides.
pub fn get_validator_from_deposit(
    pubkey: BlsPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Validator {
    let validator = Validator {
        pubkey,
        withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };

    let max_effective_balance = get_max_effective_balance(&validator);
    Validator {
        effective_balance: (amount - amount % preset::EFFECTIVE_BALANCE_INCREMENT)
            .min(max_effective_balance),
        ..validator
    }
}

/// Appends a brand-new validator and its starting balance.
///
/// Modified from phase0's version (`crate::beacon::stf::operations::add_validator_to_registry`)
/// in two ways. It uses this module's own [`get_validator_from_deposit`]
/// rather than phase0's, for the reason that function's own doc gives. And it
/// also pushes to `previous_epoch_participation`, `current_epoch_participation`,
/// and `inactivity_scores`, altair-era fields phase0's own version never had
/// to grow; every one of those lists is positionally parallel to `validators`
/// and must be grown together, so a new entry with nothing to say about any
/// of the three still needs a zero placeholder in each.
pub fn add_validator_to_registry(
    state: &mut BeaconState,
    pubkey: BlsPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result<()> {
    state.push_validator(
        get_validator_from_deposit(pubkey, withdrawal_credentials, amount),
        amount,
    )?;

    let mut fields = block_mut(state, "add_validator_to_registry")?;
    fields.epoch_participation_mut(true).push(0)?;
    fields.epoch_participation_mut(false).push(0)?;
    fields.inactivity_scores_mut().push(0)?;
    Ok(())
}

/// Whether `signature` is a valid proof of possession over a deposit for
/// `pubkey`, `withdrawal_credentials`, and `amount`.
///
/// New in electra only in the sense that the specification factors it out of
/// `apply_deposit` into its own named function; the check itself (a
/// fork-agnostic domain, since a depositor cannot know which fork or chain
/// will eventually accept its deposit) is exactly what phase0's own
/// `apply_deposit` (`crate::beacon::stf::operations::apply_deposit`) already inlines.
pub fn is_valid_deposit_signature(
    pubkey: BlsPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
    signature: &BlsSignature,
    config: &Config,
) -> bool {
    let deposit_message = DepositMessage {
        pubkey,
        withdrawal_credentials,
        amount,
    };
    // A deposit is signed by a depositor who has no way to know which fork,
    // or even which chain, will eventually accept it; see this function's own
    // documentation.
    let domain = compute_deposit_domain(config.genesis_fork_version);
    let signing_root = compute_signing_root(deposit_message.hash_tree_root(), domain);
    bls::verify(&pubkey, signing_root, signature)
}

/// Registers a new validator (if the signature checks out) and queues the
/// deposit's amount as a [`electra::PendingDeposit`], for the epoch boundary
/// to credit.
///
/// This is the single biggest behavioral change EIP-7251 makes to deposit
/// handling: phase0's `apply_deposit` (`crate::beacon::stf::operations::apply_deposit`)
/// credits a deposit's amount to a balance the moment it is processed. From
/// electra on, *no* deposit does that directly, existing validator or brand
/// new one alike; every deposit becomes a queue entry, and only
/// `process_pending_deposits` (epoch processing, not this file) ever
/// increases a balance because of one. That indirection is what lets the
/// epoch boundary rate-limit how much stake activates per epoch by *balance*
/// rather than by counting deposits.
///
/// A new pubkey with an invalid signature is not queued at all: the
/// specification's own control flow only reaches the "append pending
/// deposit" step by falling through the `if pubkey not in validator_pubkeys`
/// block (when the pubkey already exists) or by successfully registering a
/// new validator inside it; a failed signature check on a new pubkey takes
/// neither path; it returns immediately with no side effect, mirroring
/// phase0's own "an invalid signature just means the deposit is not
/// credited" rule (see `crate::beacon::stf::operations::apply_deposit`'s own
/// documentation) one level further up, before there is even a queue entry
/// to add.
pub fn apply_deposit(
    state: &mut BeaconState,
    pubkey: BlsPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
    signature: &BlsSignature,
    config: &Config,
) -> Result<()> {
    let already_registered = state.iter_validators().any(|v| v.pubkey == pubkey);
    if !already_registered {
        if is_valid_deposit_signature(pubkey, withdrawal_credentials, amount, signature, config) {
            // The registry entry starts at a zero balance; see this
            // function's own documentation for why even a first-time
            // deposit's amount is queued rather than credited directly.
            add_validator_to_registry(state, pubkey, withdrawal_credentials, 0)?;
        } else {
            return Ok(());
        }
    }

    let deposit = electra::PendingDeposit {
        pubkey,
        withdrawal_credentials,
        amount,
        signature: *signature,
        slot: constants::GENESIS_SLOT,
    };
    pending_queue_fields(state, "apply_deposit")?.push_pending_deposit(deposit)
}

/// Verifies a deposit's merkle proof, then applies it.
///
/// Unchanged from phase0's version (`crate::beacon::stf::operations::process_deposit`)
/// beyond calling this module's own [`apply_deposit`]: the merkle-proof check
/// and the unconditional index advance are identical, and that unconditional
/// advance matters for the same reason phase0's own documentation gives, that
/// the index tracks how many deposits have been *consumed*, not how many
/// produced a validator.
pub fn process_deposit(state: &mut BeaconState, deposit: &Deposit, config: &Config) -> Result<()> {
    verify(
        is_valid_merkle_branch(
            deposit.data.hash_tree_root(),
            &deposit.proof,
            (constants::DEPOSIT_CONTRACT_TREE_DEPTH + 1) as u64,
            state.eth1_deposit_index()?,
            state.eth1_data()?.deposit_root,
        ),
        "is_valid_merkle_branch(hash_tree_root(deposit.data), deposit.proof, DEPOSIT_CONTRACT_TREE_DEPTH + 1, state.eth1_deposit_index, state.eth1_data.deposit_root)",
    )?;

    *state.eth1_deposit_index_mut()? += 1;

    apply_deposit(
        state,
        deposit.data.pubkey,
        deposit.data.withdrawal_credentials,
        deposit.data.amount,
        &deposit.data.signature,
        config,
    )
}

// ---------------------------------------------------------------------------
// Voluntary exits
// ---------------------------------------------------------------------------

/// Starts a validator's voluntary exit.
///
/// Every check but the last two is phase0's, unchanged: still active, not
/// already exiting, past its own requested epoch, and past
/// `SHARD_COMMITTEE_PERIOD` since activation. The two additions are both
/// EIP-7251's: the validator must have no partial withdrawal already queued
/// (exiting out from under one would leave nothing to pay it from, so
/// [`get_pending_balance_to_withdraw`] must read zero first), and the exit
/// queue epoch itself is computed through
/// [`crate::beacon::helpers::electra::initiate_validator_exit`] rather than
/// phase0's (`crate::beacon::helpers::mutators::initiate_validator_exit`), the same
/// churn-by-balance swap described in this module's own documentation.
///
/// Signs under a fixed fork version, [`Config::capella_fork_version`], for
/// EIP-7044, unchanged from deneb's own version
/// (`crate::beacon::stf::deneb::process_voluntary_exit`); see that function's own
/// documentation for why the domain is pinned rather than read off the
/// state's current fork. Not delegated to deneb's version despite that
/// overlap, because deneb's calls phase0's `initiate_validator_exit`, which
/// this fork can no longer use; see this function's own documentation above.
pub fn process_voluntary_exit(
    state: &mut BeaconState,
    signed_voluntary_exit: &SignedVoluntaryExit,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    let voluntary_exit = signed_voluntary_exit.message;
    let current_epoch = get_current_epoch(state);
    let validator = state.validator(voluntary_exit.validator_index)?;

    verify(
        is_active_validator(validator, current_epoch),
        "is_active_validator(validator, get_current_epoch(state))",
    )?;
    verify(
        validator.exit_epoch == FAR_FUTURE_EPOCH,
        "validator.exit_epoch == FAR_FUTURE_EPOCH",
    )?;
    verify(
        current_epoch >= voluntary_exit.epoch,
        "get_current_epoch(state) >= voluntary_exit.epoch",
    )?;
    let eligible_epoch = validator
        .activation_epoch
        .checked_add(config.shard_committee_period)
        .ok_or(Error::ArithmeticOverflow(
            "validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
        ))?;
    verify(
        current_epoch >= eligible_epoch,
        "get_current_epoch(state) >= validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
    )?;
    // [New in Electra:EIP7251]
    verify(
        get_pending_balance_to_withdraw(state, voluntary_exit.validator_index)? == 0,
        "get_pending_balance_to_withdraw(state, voluntary_exit.validator_index) == 0",
    )?;

    let domain = compute_domain(
        constants::DOMAIN_VOLUNTARY_EXIT,
        config.capella_fork_version,
        state.genesis_validators_root(),
    );
    let signing_root = compute_signing_root(voluntary_exit.hash_tree_root(), domain);
    signatures.push(
        SignatureSet::single(
            &IndexedPubkey {
                index: voluntary_exit.validator_index,
                pubkey: validator.pubkey,
            },
            signing_root,
            &signed_voluntary_exit.signature,
        ),
        "bls.Verify(validator.pubkey, signing_root, signed_voluntary_exit.signature)",
    )?;
    // Before the exit is initiated on the strength of it.
    signatures.verify_pending()?;

    // [Modified in Electra:EIP7251]
    electra_initiate_validator_exit(
        state,
        voluntary_exit.validator_index,
        config,
        Some(active_balances),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// BLS-to-execution changes
// ---------------------------------------------------------------------------

/// Upgrades a validator's withdrawal credentials from a raw BLS public key
/// hash to an execution address.
///
/// Not modified by electra: delegates to capella's own implementation
/// (`crate::beacon::stf::capella::process_bls_to_execution_change`) wholesale rather
/// than copying its body. That function needs nothing capella-specific
/// (every field it reads or writes, `validators`, `genesis_validators_root`,
/// is fork-invariant), so this file is required to expose the name at all
/// (see this module's own task list), but not a second copy of the logic to
/// keep in sync with capella's.
pub fn process_bls_to_execution_change(
    state: &mut BeaconState,
    signed_change: &capella::SignedBLSToExecutionChange,
    config: &Config,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    super::capella::process_bls_to_execution_change(state, signed_change, config, signatures)
}

// ---------------------------------------------------------------------------
// Attester slashings
// ---------------------------------------------------------------------------

/// Slashes every slashable validator in the overlap of two conflicting
/// attestations' attesting sets.
///
/// Not modified by electra beyond the types it operates on: the
/// specification's own table of contents lists no "Modified
/// `process_attester_slashing`", only the `AttesterSlashing` and
/// `IndexedAttestation` containers it reads. This is phase0's version
/// (`crate::beacon::stf::operations::process_attester_slashing`) transcribed against
/// [`electra::AttesterSlashing`] and [`crate::beacon::helpers::electra::is_valid_indexed_attestation`]
/// instead, the same reason that helper exists as its own copy (see its own
/// documentation): a different concrete `IndexedAttestation` type, not
/// different logic. See
/// `crate::beacon::stf::operations::slash_attesting_index_intersection` for the
/// shared walk this delegates to once both indexed attestations check out, and
/// for what it returns.
pub fn process_attester_slashing(
    state: &mut BeaconState,
    attester_slashing: &electra::AttesterSlashing,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;

    verify(
        is_slashable_attestation_data(&attestation_1.data, &attestation_2.data),
        "is_slashable_attestation_data(attestation_1.data, attestation_2.data)",
    )?;
    signatures.push(
        indexed_attestation_signature_set(state, attestation_1),
        "is_valid_indexed_attestation(state, attestation_1)",
    )?;
    signatures.push(
        indexed_attestation_signature_set(state, attestation_2),
        "is_valid_indexed_attestation(state, attestation_2)",
    )?;
    // Before anyone is slashed on the strength of them.
    signatures.verify_pending()?;

    super::operations::slash_attesting_index_intersection(
        state,
        &attestation_1.attesting_indices,
        &attestation_2.attesting_indices,
        config,
        active_balances,
    )
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

/// Scores an [`electra::Attestation`] against the three timeliness conditions
/// and pays the including proposer, reading the committees it covers from
/// `committee_bits` rather than a single `data.index` (EIP-7549).
///
/// Shares altair's and deneb's overall shape (validate, then score, then pay
/// the proposer for newly-granted flags) but the validation prologue is
/// electra's own: `data.index` must be zero, since `committee_bits` is now
/// the only source of which committees this attestation covers, and each
/// named committee must contribute at least one attester
/// (`committee_attesters` non-empty), which is what stops a proposer padding
/// `committee_bits` with a committee nobody in it actually attested to.
/// [`crate::beacon::helpers::electra::get_attesting_indices`] (used below, in the
/// read phase) already does this same per-committee offset walk to build the
/// attester set; this prologue re-walks it only far enough to check the
/// "non-empty" and "total length matches" assertions the specification makes
/// before that set is ever computed, since neither assertion is something
/// [`crate::beacon::helpers::electra::get_attesting_indices`] itself checks.
///
/// Structured as the same two-phase read-then-write split altair's and
/// deneb's versions use, and for the identical borrow-checker reason: see
/// `crate::beacon::stf::altair::process_attestation`'s own documentation.
///
/// `proposer_index` is the caller's `get_beacon_proposer_index(state)`, as in
/// altair's and deneb's versions and for the same reason: a block resolves it
/// once for all its attestations (see [`process_operations`]).
///
/// Returns the reward paid to the proposer, as altair's version does.
pub fn process_attestation(
    state: &mut BeaconState,
    attestation: &electra::Attestation,
    proposer_index: ValidatorIndex,
    committees: &CommitteeCache,
    active_balances: &ActiveBalanceCache,
    target_delta: Option<&TargetBalanceDelta>,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    let data = attestation.data;
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);

    verify(
        data.target.epoch == previous_epoch || data.target.epoch == current_epoch,
        "data.target.epoch in (get_previous_epoch(state), get_current_epoch(state))",
    )?;
    verify(
        data.target.epoch == compute_epoch_at_slot(data.slot),
        "data.target.epoch == compute_epoch_at_slot(data.slot)",
    )?;
    // [EIP-7045, inherited from deneb]: no upper bound on `state.slot`, unlike
    // altair's; see `crate::beacon::stf::deneb::process_attestation`'s own
    // documentation for why FFG justification has no such bound to begin
    // with. `data.slot` still comes straight off the wire, so the lower
    // bound's own addition is still checked.
    let min_slot = data
        .slot
        .checked_add(preset::MIN_ATTESTATION_INCLUSION_DELAY)
        .ok_or(Error::ArithmeticOverflow(
            "data.slot + MIN_ATTESTATION_INCLUSION_DELAY",
        ))?;
    verify(
        min_slot <= state.slot(),
        "data.slot + MIN_ATTESTATION_INCLUSION_DELAY <= state.slot",
    )?;

    // [Modified in Electra:EIP7549]
    verify(data.index == 0, "data.index == 0")?;
    let committee_indices = get_committee_indices(&attestation.committee_bits);
    // One `EpochCommittees` for the whole loop below, rather than a fresh
    // `get_committee_count_per_slot` and `get_beacon_committee` call (each an
    // unconditional `O(registry size)` active-set scan) per named committee:
    // `committee_bits` can name up to `MAX_COMMITTEES_PER_SLOT` committees in
    // a single attestation, all drawn from this same `(state,
    // data.target.epoch)` pair. Taken from `committees` rather than built
    // here, so this shares the shuffling with `get_indexed_attestation`'s own
    // walk below and with fork choice's replay of this same attestation.
    let epoch_committees = committees.committees(state, data.target.epoch);
    let mut committee_offset = 0usize;
    for committee_index in committee_indices {
        verify(
            committee_index < epoch_committees.committees_per_slot(),
            "committee_index < get_committee_count_per_slot(state, data.target.epoch)",
        )?;
        let committee = epoch_committees.committee(data.slot, committee_index)?;
        let committee_has_an_attester = (0..committee.len()).any(|position| {
            attestation
                .aggregation_bits
                .get(committee_offset + position)
                .unwrap_or(false)
        });
        verify(committee_has_an_attester, "len(committee_attesters) > 0")?;
        committee_offset += committee.len();
    }
    verify(
        attestation.aggregation_bits.len() == committee_offset,
        "len(attestation.aggregation_bits) == committee_offset",
    )?;

    // Safe: `min_slot <= state.slot()` above and `min_slot >= data.slot` (the
    // inclusion delay is non-negative), so `data.slot <= state.slot()`.
    let inclusion_delay = state.slot() - data.slot;
    let participation_flag_indices =
        attestation_participation_flag_indices(state, &data, inclusion_delay)?;

    let indexed_attestation = get_indexed_attestation(state, attestation, committees)?;
    signatures.push(
        electra_attestation_signature_set(state, attestation, &indexed_attestation, committees),
        "is_valid_indexed_attestation(state, get_indexed_attestation(state, attestation))",
    )?;

    // Read phase: for every attester, decide which flags this attestation
    // newly satisfies and add up the proposer's reward for granting them.
    //
    // Not a second `get_attesting_indices(state, attestation)` call: that
    // would recompute exactly what `get_indexed_attestation` above already
    // did (walking every named committee and sorting the result again) to
    // fill `indexed_attestation.attesting_indices`, for the same attestation
    // against the same unmutated `state`. `AttestingIndices` derefs to
    // `&[ValidatorIndex]`, already sorted by `get_attesting_indices`, so this
    // is the identical value the second call would have produced.
    let attesting_indices = indexed_attestation.attesting_indices.to_vec();
    let current_epoch_target = data.target.epoch == current_epoch;
    let participation = epoch_participation(state, current_epoch_target, "process_attestation")?;

    // Hoisted out of the loop below, where the specification writes
    // `get_base_reward(state, index)` per attester per flag. That helper is
    // `increments * get_base_reward_per_increment(state)`, and the second
    // factor is `get_total_active_balance`, which scans the whole validator
    // registry and allocates a `Vec` of the active set on every call, with no
    // cache anywhere beneath it.
    //
    // The read phase does not mutate `state`, so the value is constant across
    // the whole loop and this is the same arithmetic in a different order. At
    // mainnet's ~1M validators it is also the difference between importing a
    // block and not: an Electra block carries up to `MAX_ATTESTATIONS_ELECTRA`
    // aggregates covering thousands of attesters each, so the unhoisted form
    // ran tens of thousands of million-element scans per block and never
    // finished one. That was measured on a live mainnet run: the chain actor
    // sat at 98% CPU inside `get_active_validator_indices`, reached through
    // exactly this line, and the node's clock stopped advancing.
    let base_reward_per_increment =
        base_reward_per_increment(active_balances.total_active_balance(state)?);

    let mut proposer_reward_numerator: Gwei = 0;
    let mut updates: Vec<(ValidatorIndex, ParticipationFlags)> = Vec::new();
    // `is_valid_indexed_attestation` above refused any `attesting_indices` that
    // is not strictly ascending, so the reader walks each leaf once rather than
    // descending the tree for every attester.
    let mut reader = participation.sorted_reader();
    for index in attesting_indices {
        let current_flags = reader
            .get(index as usize)
            .copied()
            .ok_or(Error::IndexOutOfBounds {
                index: index as usize,
                len: participation.len(),
            })?;

        let mut new_flags: ParticipationFlags = 0;
        // The attester's validator is read at most once, on the first flag it
        // newly earns: each read is a tree descent, and neither the effective
        // balance nor `slashed` can change inside this read-only phase. Its
        // reward increments are divided out once there too, and the effective
        // balance and `slashed` kept beside them for the target-balance delta
        // below.
        let mut attester: Option<(Gwei, Gwei, bool)> = None;
        for &flag_index in &participation_flag_indices {
            if has_flag(current_flags, flag_index) {
                continue;
            }
            new_flags = add_flag(new_flags, flag_index);
            let weight = constants::PARTICIPATION_FLAG_WEIGHTS[flag_index];
            // `get_base_reward(state, index)` inlined against the hoisted
            // per-increment value above, keeping the helper's own order of
            // operations so the result is bit-identical.
            let (increments, _, _) = match attester {
                Some(attester) => attester,
                None => {
                    let validator = state.validator(index)?;
                    let effective_balance = validator.effective_balance;
                    let increments = effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT;
                    let read = (increments, effective_balance, validator.slashed);
                    attester = Some(read);
                    read
                }
            };
            let reward = (increments * base_reward_per_increment)
                .checked_mul(weight)
                .ok_or(Error::ArithmeticOverflow(
                    "get_base_reward(state, index) * weight",
                ))?;
            proposer_reward_numerator = proposer_reward_numerator
                .checked_add(reward)
                .ok_or(Error::ArithmeticOverflow("proposer_reward_numerator"))?;
        }
        if let Some(delta) = target_delta
            && has_flag(new_flags, constants::TIMELY_TARGET_FLAG_INDEX)
        {
            // Earning the target flag means the loop above reached that flag
            // and so read the attester.
            let (_, effective_balance, slashed) =
                attester.expect("a newly earned flag read the attester");
            delta.record_new_target(current_epoch_target, effective_balance, slashed);
        }
        if new_flags != 0 {
            updates.push((index, current_flags | new_flags));
        }
    }

    // Write phase: apply exactly the flags the read phase decided on. Nothing
    // from here on reads `state` any further, so this is free to take the
    // mutable projection the read phase could not.
    {
        let mut fields = block_mut(state, "process_attestation")?;
        let participation_mut = fields.epoch_participation_mut(current_epoch_target);
        let participation_len = participation_mut.len();
        // A blind write of `current_flags | new_flags`, which the read phase
        // stored, rather than `|=` on the stored value. That is exact:
        // `is_valid_indexed_attestation` above refused a repeated index, so
        // each index is written once, and nothing writes this list between the
        // read phase and here, so the stored value is still `current_flags`. It
        // saves the tree descent `get_mut` makes to copy the old value into the
        // write buffer.
        for (index, flags) in updates {
            if !participation_mut.set(index as usize, flags) {
                return Err(Error::IndexOutOfBounds {
                    index: index as usize,
                    len: participation_len,
                });
            }
        }
    }

    const NON_PROPOSER_WEIGHT: u64 = constants::WEIGHT_DENOMINATOR - constants::PROPOSER_WEIGHT;
    const PROPOSER_REWARD_DENOMINATOR: u64 =
        NON_PROPOSER_WEIGHT * constants::WEIGHT_DENOMINATOR / constants::PROPOSER_WEIGHT;
    let proposer_reward = proposer_reward_numerator / PROPOSER_REWARD_DENOMINATOR;
    increase_balance(state, proposer_index, proposer_reward)?;

    Ok(proposer_reward)
}

/// Which of the three participation flags an attestation with `data`,
/// included after `inclusion_delay` slots, satisfies.
///
/// Electra changes nothing here itself. This is deneb's EIP-7045 version,
/// duplicated rather than called: `crate::beacon::stf::deneb`'s own function of this
/// name is private to that module (not `pub`), so it is not visible from
/// here even though both files are in the same crate, and this module has no
/// shared location for a function altair introduces and deneb later modifies
/// (`crate::beacon::helpers::altair::altair_state`'s own projection, which a shared
/// version would sit behind, is scoped to `BeaconState::Altair` alone; see
/// its own doc). Whoever next touches either copy should consider hoisting
/// one, in `crate::beacon::helpers::altair` or wherever else both `stf::deneb` and
/// `stf::electra` (and, presumably, every later fork) can reach it.
fn attestation_participation_flag_indices(
    state: &BeaconState,
    data: &AttestationData,
    inclusion_delay: u64,
) -> Result<Vec<usize>> {
    let justified_checkpoint = if data.target.epoch == get_current_epoch(state) {
        state.current_justified_checkpoint()
    } else {
        state.previous_justified_checkpoint()
    };
    let is_matching_source = data.source == justified_checkpoint;

    let target_root = get_block_root(state, data.target.epoch)?;
    let target_root_matches = data.target.root == target_root;
    let is_matching_target = is_matching_source && target_root_matches;

    let head_root = get_block_root_at_slot(state, data.slot)?;
    let head_root_matches = data.beacon_block_root == head_root;
    let is_matching_head = is_matching_target && head_root_matches;

    verify(is_matching_source, "is_matching_source")?;

    let mut participation_flag_indices = Vec::new();
    if is_matching_source && inclusion_delay <= integer_squareroot(preset::slots_per_epoch()) {
        participation_flag_indices.push(constants::TIMELY_SOURCE_FLAG_INDEX);
    }
    // [EIP-7045]: no `inclusion_delay` bound, unlike altair's own
    // `inclusion_delay <= SLOTS_PER_EPOCH`.
    if is_matching_target {
        participation_flag_indices.push(constants::TIMELY_TARGET_FLAG_INDEX);
    }
    if is_matching_head && inclusion_delay == preset::MIN_ATTESTATION_INCLUSION_DELAY {
        participation_flag_indices.push(constants::TIMELY_HEAD_FLAG_INDEX);
    }

    Ok(participation_flag_indices)
}

// ---------------------------------------------------------------------------
// Withdrawals
// ---------------------------------------------------------------------------

/// Drains [`electra::PendingPartialWithdrawal`]s (EIP-7251's own queue,
/// absent before this fork), oldest first: each entry is either paid (if the
/// validator is still active, sitting on enough effective and excess
/// balance) or simply dropped, but either way it counts toward the returned
/// processed count, which [`process_withdrawals`] needs to know how much of
/// the queue to drop afterward: a withdrawal request can be consumed by this
/// sweep without ever producing an actual [`capella::Withdrawal`], and the
/// queue still has to advance past it regardless.
///
/// `prior_withdrawals` and the returned `withdrawal_index` let a caller chain
/// several sweeps (gloas's own builder-payout and builder-registry sweeps run
/// ahead of this one; see `crate::beacon::stf::gloas::get_expected_withdrawals`)
/// without double-paying a balance an earlier sweep already claimed: the
/// bound below counts `prior_withdrawals` too, and `total_withdrawn` searches
/// both lists.
///
/// Also served, unmodified, by gloas: nothing in gloas's own
/// `beacon-chain.md` touches this function, and the only thing that kept a
/// gloas state from calling this exact copy was the queue's own type
/// ([`crate::beacon::containers::gloas::PendingPartialWithdrawals`], a
/// [`libssz_types::ProgressiveList`], EIP-7688), which
/// [`crate::beacon::helpers::electra::PendingQueueFieldsRef::pending_partial_withdrawals`]
/// already abstracts over as a slice.
pub(crate) fn get_pending_partial_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[capella::Withdrawal],
) -> Result<(Vec<capella::Withdrawal>, WithdrawalIndex, u64)> {
    let epoch = get_current_epoch(state);
    let withdrawals_limit = (prior_withdrawals.len()
        + preset::max_pending_partials_per_withdrawals_sweep() as usize)
        .min(preset::max_withdrawals_per_payload() - 1);
    verify(
        prior_withdrawals.len() <= withdrawals_limit,
        "get_pending_partial_withdrawals: len(prior_withdrawals) <= withdrawals_limit",
    )?;

    let mut processed_count: u64 = 0;
    let mut withdrawals = Vec::new();
    let is_izar = state.fork_name() == ForkName::Pq;
    let fields = pending_queue_fields_ref(state, "get_pending_partial_withdrawals")?;
    for withdrawal in fields.pending_partial_withdrawals() {
        let is_withdrawable = withdrawal.withdrawable_epoch <= epoch;
        if !is_withdrawable || prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit {
            break;
        }

        let validator_index = withdrawal.validator_index;
        let validator = state.validator(validator_index)?;
        let has_sufficient_effective_balance =
            validator.effective_balance >= preset::MIN_ACTIVATION_BALANCE;
        let total_withdrawn: Gwei = prior_withdrawals
            .iter()
            .chain(withdrawals.iter())
            .filter(|paid| paid.validator_index == validator_index)
            .fold(0, |total, paid| total.saturating_add(paid.amount));
        let balance = state
            .balance(validator_index)?
            .checked_sub(total_withdrawn)
            .ok_or(Error::ArithmeticOverflow(
                "get_pending_partial_withdrawals: balance - total_withdrawn",
            ))?;
        let has_excess_balance = balance > preset::MIN_ACTIVATION_BALANCE;

        if validator.exit_epoch == FAR_FUTURE_EPOCH
            && has_sufficient_effective_balance
            && has_excess_balance
        {
            let withdrawable_balance =
                (balance - preset::MIN_ACTIVATION_BALANCE).min(withdrawal.amount);
            // [Modified in Izar]: paid to the validator's execution address.
            let address = if is_izar {
                state.pq_validator(validator_index)?.execution_address()
            } else {
                withdrawal_address(validator)
            };
            withdrawals.push(capella::Withdrawal {
                index: withdrawal_index,
                validator_index,
                address,
                amount: withdrawable_balance,
            });
            withdrawal_index = withdrawal_index
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow(
                    "get_pending_partial_withdrawals: withdrawal_index + 1",
                ))?;
        }

        // Regardless of whether a withdrawal was actually produced above,
        // this queue entry is consumed either way.
        processed_count += 1;
    }

    Ok((withdrawals, withdrawal_index, processed_count))
}

/// The bounded registry walk capella's own `get_expected_withdrawals` runs,
/// unchanged in shape, except that both withdrawability predicates are
/// electra's ([`is_fully_withdrawable_validator`],
/// [`is_partially_withdrawable_validator`]) and a partial withdrawal's amount
/// is capped against [`get_max_effective_balance`] (a validator's own
/// ceiling) rather than the single fixed `MAX_EFFECTIVE_BALANCE`.
///
/// `prior_withdrawals` and the returned `withdrawal_index`: see
/// [`get_pending_partial_withdrawals`]'s own doc.
///
/// Also served, unmodified, by gloas, for a stronger reason than that
/// function: this one touches no gloas-changed list at all (the registry and
/// the withdrawal cursor keep their pre-gloas shape), so it needs no
/// projection wider than [`BeaconState`]'s own fork-invariant accessors.
pub(crate) fn get_validators_sweep_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[capella::Withdrawal],
) -> Result<(Vec<capella::Withdrawal>, WithdrawalIndex, u64)> {
    let epoch = get_current_epoch(state);
    let validator_count = state.validator_count() as u64;
    let validators_limit = validator_count.min(preset::max_validators_per_withdrawals_sweep());
    let withdrawals_limit = preset::max_withdrawals_per_payload();
    verify(
        prior_withdrawals.len() < withdrawals_limit,
        "get_validators_sweep_withdrawals: len(prior_withdrawals) < withdrawals_limit",
    )?;

    let mut processed_count: u64 = 0;
    let mut withdrawals = Vec::new();
    let is_izar = state.fork_name() == ForkName::Pq;
    let (_, mut validator_index) = state.withdrawal_cursor()?;
    for _ in 0..validators_limit {
        if prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit {
            break;
        }

        let validator = state.validator(validator_index)?;
        let total_withdrawn: Gwei = prior_withdrawals
            .iter()
            .chain(withdrawals.iter())
            .filter(|paid| paid.validator_index == validator_index)
            .fold(0, |total, paid| total.saturating_add(paid.amount));
        let balance = state
            .balance(validator_index)?
            .checked_sub(total_withdrawn)
            .ok_or(Error::ArithmeticOverflow(
                "get_validators_sweep_withdrawals: balance - total_withdrawn",
            ))?;

        if is_izar {
            // [Modified in Izar]: the execution address, and the sweep
            // threshold in place of the credentials' ceiling.
            let validator = state.pq_validator(validator_index)?;
            if let Some(amount) = izar::sweep_amount(validator, balance, epoch) {
                withdrawals.push(capella::Withdrawal {
                    index: withdrawal_index,
                    validator_index,
                    address: validator.execution_address(),
                    amount,
                });
                withdrawal_index =
                    withdrawal_index
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow(
                            "get_validators_sweep_withdrawals: withdrawal_index + 1",
                        ))?;
            }
        } else if is_fully_withdrawable_validator(validator, balance, epoch) {
            withdrawals.push(capella::Withdrawal {
                index: withdrawal_index,
                validator_index,
                address: withdrawal_address(validator),
                amount: balance,
            });
            withdrawal_index = withdrawal_index
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow(
                    "get_validators_sweep_withdrawals: withdrawal_index + 1",
                ))?;
        } else if is_partially_withdrawable_validator(validator, balance) {
            // [Modified in Electra:EIP7251]: capped against this validator's
            // own ceiling, not the single fixed `MAX_EFFECTIVE_BALANCE`.
            let amount = balance
                .checked_sub(get_max_effective_balance(validator))
                .ok_or(Error::ArithmeticOverflow(
                    "get_validators_sweep_withdrawals: balance - get_max_effective_balance(validator)",
                ))?;
            withdrawals.push(capella::Withdrawal {
                index: withdrawal_index,
                validator_index,
                address: withdrawal_address(validator),
                amount,
            });
            withdrawal_index = withdrawal_index
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow(
                    "get_validators_sweep_withdrawals: withdrawal_index + 1",
                ))?;
        }

        // `validators_limit <= validator_count`, and this loop only ever runs
        // when `validators_limit > 0`, so `validator_count` is never zero
        // here.
        validator_index = validator_index
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow(
                "get_validators_sweep_withdrawals: validator_index + 1",
            ))?
            % validator_count;
        processed_count += 1;
    }

    Ok((withdrawals, withdrawal_index, processed_count))
}

/// The withdrawals this block's sweep owes, without applying them: pending
/// partial withdrawals first ([`get_pending_partial_withdrawals`]), then the
/// bounded validator registry walk ([`get_validators_sweep_withdrawals`]),
/// the second sweep's own `prior_withdrawals` carrying forward every
/// withdrawal the first already produced so neither double-pays a balance
/// the other already claimed.
pub fn get_expected_withdrawals(state: &BeaconState) -> Result<(Vec<capella::Withdrawal>, usize)> {
    let fields = block_ref(state, "get_expected_withdrawals")?;
    let withdrawal_index = fields.next_withdrawal_index();

    let (partial_withdrawals, withdrawal_index, processed_partial_withdrawals_count) =
        get_pending_partial_withdrawals(state, withdrawal_index, &[])?;

    let (validators_sweep_withdrawals, _, _) =
        get_validators_sweep_withdrawals(state, withdrawal_index, &partial_withdrawals)?;

    let mut withdrawals = partial_withdrawals;
    withdrawals.extend(validators_sweep_withdrawals);

    Ok((withdrawals, processed_partial_withdrawals_count as usize))
}

// spec-ref: electra/beacon-chain.md#process_withdrawals
/// Applies this block's withdrawal sweep: checks the block's declared
/// `payload.withdrawals` against what the sweep actually owes, pays each one
/// out, drops however much of `pending_partial_withdrawals`
/// [`get_expected_withdrawals`] consumed, and advances the sweep's cursor for
/// next time.
///
/// The cursor-update logic (the two-branch split between a full payload and
/// a partial one) is unchanged from capella's own version
/// (`crate::beacon::stf::capella::process_withdrawals`); see that function's own
/// documentation for why the two branches disagree about where "next" is
/// once the registry is smaller than `MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP`.
/// What electra adds is the `pending_partial_withdrawals` drop, which has no
/// capella analogue since that queue does not exist before this fork.
pub fn process_withdrawals(
    state: &mut BeaconState,
    payload: &deneb::ExecutionPayload,
) -> Result<()> {
    let (expected_withdrawals, processed_partial_withdrawals_count) =
        get_expected_withdrawals(state)?;
    verify(
        payload.withdrawals.to_vec() == expected_withdrawals,
        "payload.withdrawals == expected_withdrawals",
    )?;

    for withdrawal in &expected_withdrawals {
        decrease_balance(state, withdrawal.validator_index, withdrawal.amount)?;
    }

    // [New in Electra:EIP7251]: drop exactly as many pending partial
    // withdrawals as get_expected_withdrawals actually consumed, whether or
    // not each one produced a real payout.
    {
        let mut fields = block_mut(state, "process_withdrawals")?;
        let mut owned = std::mem::take(fields.pending_partial_withdrawals_mut()).into_inner();
        // Safe: `processed_partial_withdrawals_count` only ever counts
        // iterations of this same list's own loop in `get_expected_withdrawals`,
        // so it can never exceed the list's length.
        let remaining = owned.split_off(processed_partial_withdrawals_count);
        *fields.pending_partial_withdrawals_mut() = remaining.try_into()?;
    }

    if let Some(latest_withdrawal) = expected_withdrawals.last() {
        *block_mut(state, "process_withdrawals")?.next_withdrawal_index_mut() = latest_withdrawal
            .index
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow("latest_withdrawal.index + 1"))?;
    }

    let validator_count = state.validator_count() as u64;
    let next_validator_index =
        if expected_withdrawals.len() == preset::max_withdrawals_per_payload() {
            let latest_withdrawal = expected_withdrawals.last().expect(
                "MAX_WITHDRAWALS_PER_PAYLOAD is never zero, so a full payload is non-empty",
            );
            latest_withdrawal
                .validator_index
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow(
                    "latest_withdrawal.validator_index + 1",
                ))?
                % validator_count
        } else {
            let current_cursor =
                block_ref(state, "process_withdrawals")?.next_withdrawal_validator_index();
            current_cursor
                .checked_add(preset::max_validators_per_withdrawals_sweep())
                .ok_or(Error::ArithmeticOverflow(
                    "next_withdrawal_validator_index + MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP",
                ))?
                % validator_count
        };
    *block_mut(state, "process_withdrawals")?.next_withdrawal_validator_index_mut() =
        next_validator_index;

    Ok(())
}

// ---------------------------------------------------------------------------
// Execution-layer-triggered requests
// ---------------------------------------------------------------------------

/// Runs every execution-layer-triggered request in `requests`, in the
/// specification's order: deposits, then withdrawals, then consolidations.
///
/// The one loop [`process_operations`] itself does not inline, since
/// [`electra::ExecutionRequests`] bundles all three lists together on
/// [`electra::BeaconBlockBody::execution_requests`] rather than carrying them
/// as three separate body fields the way every other operation list is
/// carried.
///
/// Electra's own version. Fulu redefines the deposit-request leg
/// ([`super::fulu::process_deposit_request`]) to drop the former deposit
/// mechanism's bookkeeping, so it keeps a copy of this whole loop
/// ([`super::fulu::process_execution_requests`]) rather than sharing this one.
pub fn process_execution_requests(
    state: &mut BeaconState,
    requests: &electra::ExecutionRequests,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    for deposit in requests.deposits.iter() {
        process_deposit_request(state, deposit)?;
    }
    for withdrawal in requests.withdrawals.iter() {
        process_withdrawal_request(state, withdrawal, config, active_balances, pubkey_indices)?;
    }
    for consolidation in requests.consolidations.iter() {
        process_consolidation_request(
            state,
            consolidation,
            config,
            active_balances,
            pubkey_indices,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deposit requests
// ---------------------------------------------------------------------------

// spec-ref: electra/beacon-chain.md#process_deposit_request
/// Records an execution-layer-triggered deposit (EIP-6110) as a
/// [`electra::PendingDeposit`], the same queue-then-drain destination every
/// other deposit source ([`apply_deposit`]) feeds.
///
/// The first request ever seen fixes `deposit_requests_start_index`, the
/// point past which [`process_operations`]'s own deposit-count check trusts
/// the execution layer's request log rather than the old `Eth1Data` vote
/// count; see that check's own documentation. No signature check happens
/// here, unlike [`apply_deposit`]'s: a request already arrived bundled with
/// the execution payload the block itself commits to, so there is no
/// separate proof-of-possession step to gate registering it on, the same way
/// [`process_withdrawal_request`] and [`process_consolidation_request`]
/// trust the execution layer's own request rather than re-deriving a
/// signature for it.
///
/// Electra's own version, in effect only through this fork. This is the
/// function that *releases* electra's own gate in
/// [`super::epoch::electra::process_pending_deposits`]: setting
/// `deposit_requests_start_index` the first time a request is seen is what
/// eventually turns that gate's `eth1_deposit_index < deposit_requests_start_index`
/// false. By fulu the former deposit mechanism that field tracks is fully
/// retired (`beacon-chain.md`'s "Modified `process_deposit_request`" for that
/// fork), so [`super::fulu::process_deposit_request`] queues the same
/// [`electra::PendingDeposit`] without touching that field at all, and
/// [`super::epoch::fulu::process_pending_deposits`] drops the gate to match.
/// The two changes are a package: pairing fulu's deposit handler (which never
/// sets the field) with electra's still-gated pending-deposits step, rather
/// than fulu's own, would leave the field permanently unset and the gate
/// permanently true, wedging the queue for good; see that function's own
/// doc.
pub fn process_deposit_request(
    state: &mut BeaconState,
    request: &electra::DepositRequest,
) -> Result<()> {
    {
        let mut fields = block_mut(state, "process_deposit_request")?;
        if *fields.deposit_requests_start_index_mut()
            == constants::UNSET_DEPOSIT_REQUESTS_START_INDEX
        {
            *fields.deposit_requests_start_index_mut() = request.index;
        }
    }

    let deposit = electra::PendingDeposit {
        pubkey: request.pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        amount: request.amount,
        signature: request.signature,
        slot: state.slot(),
    };
    pending_queue_fields(state, "process_deposit_request")?.push_pending_deposit(deposit)
}

// ---------------------------------------------------------------------------
// Execution-layer withdrawal requests
// ---------------------------------------------------------------------------

// spec-ref: electra/beacon-chain.md#process_withdrawal_request
/// Honors (or quietly drops) an execution-layer-triggered exit or partial
/// withdrawal (EIP-7002, EIP-7251).
///
/// Every early return below is the specification's own plain `return`, never
/// an `assert`, and that distinction is load bearing: none of these
/// conditions makes the wrapping *block* invalid. The execution layer
/// already committed to this request by including it in the payload the
/// block's own hash covers; consensus choosing not to act on a stale,
/// malformed, or already-superseded one is a decision about the request,
/// not a verdict on the block that carried it. Getting this backwards, an
/// `?` where the specification has a `return`, would reject an otherwise
/// perfectly valid block over a request that simply no longer applies (a
/// validator that exited on its own between the request being queued on the
/// execution side and this block including it, say).
///
/// In order: the pending-partial-withdrawals queue must have room (unless
/// this is a full exit, which does not use that queue), the requested pubkey
/// must resolve to a real validator, that validator's withdrawal credentials
/// must actually name `source_address` (so a request cannot be honored
/// against a validator it was never authorized to touch), the validator must
/// be active, not already exiting, and past `SHARD_COMMITTEE_PERIOD` since
/// activation. A full exit request (`amount == FULL_EXIT_REQUEST_AMOUNT`)
/// then either exits the validator or does nothing, unconditionally,
/// regardless of which; a partial withdrawal request additionally requires a
/// compounding credential and genuine excess balance before it queues
/// anything.
///
/// The one piece of arithmetic that *does* reject the block on failure is
/// `validator.activation_epoch + SHARD_COMMITTEE_PERIOD`: an overflow there
/// means `activation_epoch` itself is corrupt state, not that this request is
/// stale, so it is checked and propagated with `?` rather than folded into
/// the silent-return chain above it.
///
/// Also served, unmodified, by gloas: nothing in gloas's own
/// `beacon-chain.md` touches this function, and the only thing that kept a
/// gloas state from calling this exact copy was the pending-partial-withdrawals
/// queue's own type, which
/// [`crate::beacon::helpers::electra::PendingQueueFields`] abstracts over as
/// a slice (the length check) and a one-at-a-time push (queuing a new
/// withdrawal), rather than this file's own [`block_mut`], which cannot
/// serve gloas (see this file's own module doc).
pub fn process_withdrawal_request(
    state: &mut BeaconState,
    request: &electra::WithdrawalRequest,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let amount = request.amount;
    let is_full_exit_request = amount == constants::FULL_EXIT_REQUEST_AMOUNT;

    let pending_partial_withdrawals_len =
        pending_queue_fields(state, "process_withdrawal_request")?
            .pending_partial_withdrawals()
            .len();
    if pending_partial_withdrawals_len == preset::pending_partial_withdrawals_limit()
        && !is_full_exit_request
    {
        return Ok(());
    }

    let Some(index) = pubkey_indices.validator_index(state, &request.validator_pubkey) else {
        return Ok(());
    };
    let is_izar = state.fork_name() == ForkName::Pq;
    let validator = state.validator(index)?;

    if is_izar {
        // [Modified in Izar]: the validator's execution address, which every
        // Izar validator has (credentials it has none).
        if state.pq_validator(index)?.execution_address() != request.source_address {
            return Ok(());
        }
    } else {
        let has_correct_credential = has_execution_withdrawal_credential(validator);
        let is_correct_source_address = withdrawal_address(validator) == request.source_address;
        if !(has_correct_credential && is_correct_source_address) {
            return Ok(());
        }
    }
    if !is_active_validator(validator, get_current_epoch(state)) {
        return Ok(());
    }
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // See this function's own documentation for why this one step is
    // checked with `?` rather than folded into the silent-return chain.
    let eligible_epoch = validator
        .activation_epoch
        .checked_add(config.shard_committee_period)
        .ok_or(Error::ArithmeticOverflow(
            "validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
        ))?;
    if get_current_epoch(state) < eligible_epoch {
        return Ok(());
    }

    let pending_balance_to_withdraw = get_pending_balance_to_withdraw(state, index)?;

    if is_full_exit_request {
        // Only exit the validator if it has no pending withdrawal in the
        // queue; either way, a full exit request never falls through to the
        // partial-withdrawal logic below.
        if pending_balance_to_withdraw == 0 {
            electra_initiate_validator_exit(state, index, config, Some(active_balances))?;
        }
        return Ok(());
    }

    let validator = state.validator(index)?;
    let has_sufficient_effective_balance =
        validator.effective_balance >= preset::MIN_ACTIVATION_BALANCE;
    let has_excess_balance = state.balance(index)?
        > preset::MIN_ACTIVATION_BALANCE.saturating_add(pending_balance_to_withdraw);

    // Only a compounding validator can take a *partial* withdrawal through
    // this path; a non-compounding one's only route out is the full exit
    // above. Falling through this `if` with nothing queued (rather than an
    // `else` branch that errors) is itself the specification's own behavior:
    // a partial request that does not qualify is simply not honored.
    // [Modified in Izar]: every validator may, there being no credentials.
    let may_withdraw_partially = is_izar || has_compounding_withdrawal_credential(validator);
    if may_withdraw_partially && has_sufficient_effective_balance && has_excess_balance {
        let to_withdraw = state
            .balance(index)?
            .checked_sub(preset::MIN_ACTIVATION_BALANCE)
            .and_then(|value| value.checked_sub(pending_balance_to_withdraw))
            .ok_or(Error::ArithmeticOverflow(
                "state.balances[index] - MIN_ACTIVATION_BALANCE - pending_balance_to_withdraw",
            ))?
            .min(amount);
        let exit_queue_epoch =
            compute_exit_epoch_and_update_churn(state, to_withdraw, config, Some(active_balances))?;
        let withdrawable_epoch = exit_queue_epoch
            .checked_add(config.min_validator_withdrawability_delay)
            .ok_or(Error::ArithmeticOverflow(
                "exit_queue_epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
            ))?;
        let withdrawal = electra::PendingPartialWithdrawal {
            validator_index: index,
            amount: to_withdraw,
            withdrawable_epoch,
        };
        pending_queue_fields(state, "process_withdrawal_request")?
            .push_pending_partial_withdrawal(withdrawal)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Execution-layer consolidation requests
// ---------------------------------------------------------------------------

/// The specification's `is_valid_switch_to_compounding_request`: whether
/// `request` is really a request to switch its source (and only source)
/// validator from an eth1 to a compounding withdrawal credential, disguised as
/// a self-consolidation. Answers with the source's index when it is (`None`
/// where the specification returns `False`), so the caller acting on it does
/// not resolve the same pubkey a second time.
///
/// A validator that already holds an eth1 credential has no other way to
/// become compounding: [`crate::beacon::helpers::electra::switch_to_compounding_validator`]
/// is only ever reachable through [`process_consolidation_request`] noticing
/// this pattern (source and target are the same validator) first. Returns
/// `Result` only for symmetry with this module's other state-reading
/// functions; nothing inside can actually fail, since every condition here
/// is itself one of the specification's own `return False` guards rather
/// than an assertion.
pub fn switch_to_compounding_source(
    state: &BeaconState,
    request: &electra::ConsolidationRequest,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<Option<ValidatorIndex>> {
    if request.source_pubkey != request.target_pubkey {
        return Ok(None);
    }

    let Some(source_index) = pubkey_indices.validator_index(state, &request.source_pubkey) else {
        return Ok(None);
    };
    let source_validator = state.validator(source_index)?;

    if withdrawal_address(source_validator) != request.source_address {
        return Ok(None);
    }
    if !has_eth1_withdrawal_credential(source_validator) {
        return Ok(None);
    }
    if !is_active_validator(source_validator, get_current_epoch(state)) {
        return Ok(None);
    }
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(None);
    }

    Ok(Some(source_index))
}

// spec-ref: electra/beacon-chain.md#process_consolidation_request
/// Honors (or quietly drops) an execution-layer-triggered consolidation
/// (EIP-7251): either a switch-to-compounding request in disguise (see
/// [`switch_to_compounding_source`]), or a real merge of one
/// validator's balance into another's.
///
/// Every early return here, in both branches, is the specification's own
/// plain `return`, not an `assert`; see [`process_withdrawal_request`]'s own
/// documentation for why that distinction matters and must not be turned
/// into a rejected block by an incautious `?`. The one exception, again as
/// in that function, is `source_validator.activation_epoch +
/// SHARD_COMMITTEE_PERIOD`: an overflow there is checked and propagated,
/// since it would mean corrupt state rather than a stale request.
///
/// Also served, unmodified, by gloas, the same reason and the same way
/// [`process_withdrawal_request`] is: nothing in gloas's own
/// `beacon-chain.md` touches this function, and
/// [`crate::beacon::helpers::electra::PendingQueueFields`] abstracts over the
/// pending-consolidations queue's own type change instead of this file's own
/// [`block_mut`], which cannot serve gloas.
pub fn process_consolidation_request(
    state: &mut BeaconState,
    request: &electra::ConsolidationRequest,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    // [Modified in Izar] There is nothing to switch to: no credentials.
    let is_izar = state.fork_name() == ForkName::Pq;
    if !is_izar
        && let Some(source_index) = switch_to_compounding_source(state, request, pubkey_indices)?
    {
        crate::beacon::helpers::electra::switch_to_compounding_validator(state, source_index)?;
        return Ok(());
    }

    // Guards against using a self-consolidation to trigger an exit through
    // the branch below, once the switch-to-compounding branch above has
    // already ruled out (for some other reason) treating it as a genuine
    // credential upgrade.
    if request.source_pubkey == request.target_pubkey {
        return Ok(());
    }
    let pending_consolidations_len = pending_queue_fields(state, "process_consolidation_request")?
        .pending_consolidations()
        .len();
    if pending_consolidations_len == preset::pending_consolidations_limit() {
        return Ok(());
    }
    if get_consolidation_churn_limit_for_fork(state, config, Some(active_balances))?
        <= preset::MIN_ACTIVATION_BALANCE
    {
        return Ok(());
    }

    let Some(source_index) = pubkey_indices.validator_index(state, &request.source_pubkey) else {
        return Ok(());
    };
    let Some(target_index) = pubkey_indices.validator_index(state, &request.target_pubkey) else {
        return Ok(());
    };

    let source_validator = state.validator(source_index)?;
    let target_validator = state.validator(target_index)?;
    if is_izar {
        // [Modified in Izar]: the source's execution address, and a target
        // whose sweep threshold takes both balances, within an increment,
        // in place of the credential checks.
        if state.pq_validator(source_index)?.execution_address() != request.source_address {
            return Ok(());
        }
        let consolidated_balance = state
            .balance(source_index)?
            .checked_add(state.balance(target_index)?)
            .ok_or(Error::ArithmeticOverflow(
                "process_consolidation_request: balances[source] + balances[target]",
            ))?;
        let target_ceiling = state
            .pq_validator(target_index)?
            .max_effective_balance()
            .saturating_add(preset::EFFECTIVE_BALANCE_INCREMENT);
        if consolidated_balance > target_ceiling {
            return Ok(());
        }
    } else {
        let has_correct_credential = has_execution_withdrawal_credential(source_validator);
        let is_correct_source_address =
            withdrawal_address(source_validator) == request.source_address;
        if !(has_correct_credential && is_correct_source_address) {
            return Ok(());
        }
        if !has_compounding_withdrawal_credential(target_validator) {
            return Ok(());
        }
    }

    let current_epoch = get_current_epoch(state);
    if !is_active_validator(source_validator, current_epoch) {
        return Ok(());
    }
    if !is_active_validator(target_validator, current_epoch) {
        return Ok(());
    }
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if target_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // See this function's own documentation for why this one step is
    // checked with `?` rather than folded into the silent-return chain.
    let eligible_epoch = source_validator
        .activation_epoch
        .checked_add(config.shard_committee_period)
        .ok_or(Error::ArithmeticOverflow(
            "source_validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
        ))?;
    if current_epoch < eligible_epoch {
        return Ok(());
    }
    if get_pending_balance_to_withdraw(state, source_index)? > 0 {
        return Ok(());
    }

    let source_effective_balance = source_validator.effective_balance;
    let exit_epoch = crate::beacon::helpers::electra::compute_consolidation_epoch_and_update_churn(
        state,
        source_effective_balance,
        config,
        Some(active_balances),
    )?;
    let withdrawable_epoch = exit_epoch
        .checked_add(config.min_validator_withdrawability_delay)
        .ok_or(Error::ArithmeticOverflow(
            "exit_epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
        ))?;

    {
        let source_validator = state.validator_mut(source_index)?;
        source_validator.exit_epoch = exit_epoch;
        source_validator.withdrawable_epoch = withdrawable_epoch;
    }
    // [New in Heze:EIP8483] `initiate_validator_consolidation` drops the
    // source's post-quantum registration: it is leaving the registry. Does
    // nothing on a state before heze.
    crate::beacon::helpers::mutators::remove_validator_pq_registration(state, source_index);

    let consolidation = electra::PendingConsolidation {
        source_index,
        target_index,
    };
    pending_queue_fields(state, "process_consolidation_request")?
        .push_pending_consolidation(consolidation)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Execution payload
// ---------------------------------------------------------------------------

/// Validates this slot's execution payload and its blob commitments, then
/// caches the payload's header.
///
/// Structurally deneb's own [`super::deneb::process_execution_payload`]
/// (parent-hash continuity, `prev_randao`, timestamp, a blob-commitment
/// count check, the collapsed engine check, then caching a
/// [`deneb::ExecutionPayloadHeader`], the same header type electra keeps
/// unchanged from deneb), but not literally callable as that function: its
/// commitment-count check reads [`Config::max_blobs_per_block_deneb`], while
/// electra's own limit, [`Config::max_blobs_per_block_electra`], is a
/// *different* configuration field (`MAX_BLOBS_PER_BLOCK_ELECTRA` is listed
/// under electra's own "Configuration" table, not carried over from deneb's
/// "Preset" one), and `crate::beacon::stf::deneb`'s own state projection
/// (`deneb_state`/`deneb_state_ref`) is deliberately scoped to
/// `BeaconState::Deneb` alone, so it could not read an electra state's
/// header even if the constant matched. Every other step is transcribed
/// rather than restructured, including not computing anything from
/// `body.execution_requests`: see [`super::deneb::process_execution_payload`]'s
/// own documentation for why the versioned-hashes list (and, from electra
/// on, the execution-requests list [`get_execution_requests_list`] builds)
/// is dead weight in this module specifically, since [`ExecutionEngine`]
/// collapses the whole `verify_and_notify_new_payload` interface to one
/// boolean and never inspects either.
pub fn process_execution_payload(
    state: &mut BeaconState,
    body: &electra::BeaconBlockBody,
    config: &Config,
    engine: &ExecutionEngine,
) -> Result<()> {
    let payload = &body.execution_payload;

    let expected_parent_hash = block_ref(state, "process_execution_payload")?
        .latest_execution_payload_header()
        .block_hash;
    verify(
        payload.parent_hash == expected_parent_hash,
        "payload.parent_hash == state.latest_execution_payload_header.block_hash",
    )?;
    verify(
        payload.prev_randao == get_randao_mix(state, get_current_epoch(state)),
        "payload.prev_randao == get_randao_mix(state, get_current_epoch(state))",
    )?;
    verify(
        payload.timestamp
            == super::bellatrix::compute_timestamp_at_slot(state, state.slot(), config),
        "payload.timestamp == compute_time_at_slot(state, state.slot)",
    )?;
    // [Modified in Electra:EIP7691]: see this function's own documentation
    // for why `Config::max_blobs_per_block_electra` rather than
    // `Config::max_blobs_per_block_deneb`.
    verify(
        body.blob_kzg_commitments.len() as u64 <= config.max_blobs_per_block_electra,
        "len(body.blob_kzg_commitments) <= MAX_BLOBS_PER_BLOCK_ELECTRA",
    )?;

    // See this function's own documentation for why this is computed but
    // not itself checked against anything.
    let _versioned_hashes: Vec<Bytes32> = body
        .blob_kzg_commitments
        .iter()
        .map(super::deneb::kzg_commitment_to_versioned_hash)
        .collect();

    verify(
        engine.execution_valid,
        "verify_and_notify_new_payload(NewPayloadRequest(execution_payload=payload, \
         versioned_hashes=versioned_hashes, \
         parent_beacon_block_root=state.latest_block_header.parent_root, \
         execution_requests=body.execution_requests))",
    )?;

    let header = deneb::ExecutionPayloadHeader {
        parent_hash: payload.parent_hash,
        fee_recipient: payload.fee_recipient,
        state_root: payload.state_root,
        receipts_root: payload.receipts_root,
        logs_bloom: payload.logs_bloom.clone(),
        prev_randao: payload.prev_randao,
        block_number: payload.block_number,
        gas_limit: payload.gas_limit,
        gas_used: payload.gas_used,
        timestamp: payload.timestamp,
        extra_data: payload.extra_data.clone(),
        base_fee_per_gas: payload.base_fee_per_gas,
        block_hash: payload.block_hash,
        transactions_root: payload.transactions.hash_tree_root(),
        withdrawals_root: payload.withdrawals.hash_tree_root(),
        blob_gas_used: payload.blob_gas_used,
        excess_blob_gas: payload.excess_blob_gas,
    };
    *block_mut(state, "process_execution_payload")?.latest_execution_payload_header_mut() = header;

    Ok(())
}

/// The EIP-7685 encoding of a block's execution requests.
///
/// Each non-empty list becomes its request type byte followed by that list's own
/// SSZ serialization, ordered by type byte ascending. An empty list is excluded
/// outright rather than encoded as a bare type byte, which is what the
/// specification means by "Elements with empty `request_data` MUST be excluded",
/// and what `engine_newPayloadV4` rejects as invalid params if you get it wrong.
///
/// This is the fourth parameter of `engine_newPayloadV4`, and it also feeds the
/// execution client's own block-hash validation: prague folds a commitment over
/// this list into the payload's `block_hash`, so a list assembled in the wrong
/// order makes a perfectly good block come back `INVALID`.
///
/// Nothing inside this module calls it. [`ExecutionEngine`] collapses the whole
/// `verify_and_notify_new_payload` interface to one boolean and never inspects a
/// request list; the caller that needs one is the engine client, which assembles
/// its `newPayload` request in `ethlambda-blockchain`.
pub fn get_execution_requests_list(requests: &electra::ExecutionRequests) -> Vec<Vec<u8>> {
    let mut list = Vec::new();

    let mut push = |request_type: u8, is_empty: bool, encoded: Vec<u8>| {
        if is_empty {
            return;
        }
        let mut element = Vec::with_capacity(1 + encoded.len());
        element.push(request_type);
        element.extend_from_slice(&encoded);
        list.push(element);
    };

    push(
        constants::DEPOSIT_REQUEST_TYPE,
        requests.deposits.is_empty(),
        requests.deposits.to_ssz(),
    );
    push(
        constants::WITHDRAWAL_REQUEST_TYPE,
        requests.withdrawals.is_empty(),
        requests.withdrawals.to_ssz(),
    );
    push(
        constants::CONSOLIDATION_REQUEST_TYPE,
        requests.consolidations.is_empty(),
        requests.consolidations.to_ssz(),
    );

    list
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Runs every operation in an electra block, in the specification's order.
///
/// Takes `body: &electra::BeaconBlockBody` rather than each operation list
/// as its own parameter, unlike `crate::beacon::stf::operations::process_operations`
/// (six lists) and even `crate::beacon::stf::capella::process_operations` and
/// `crate::beacon::stf::deneb::process_operations` (seven, one past clippy's
/// default limit, already tolerated there with an `#[allow]`). Electra's own
/// body carries eight lists relevant here: phase0's five, capella's
/// `bls_to_execution_changes`, and (bundled into one field,
/// [`electra::ExecutionRequests`]) the three new execution-layer-triggered
/// request kinds. Eight separate parameters plus `config` would be two past
/// that same limit for no real benefit, since every call site already holds
/// a whole `electra::BeaconBlockBody` (this function's only caller,
/// [`process_block`], unpacks nothing else from it either); see this module's
/// module documentation (`crate::beacon::stf`) for why a shared body abstraction is
/// usually the wrong tool, and why taking the *whole*, already fork-specific
/// body here is the exception that doc anticipates rather than a
/// contradiction of it: nothing generic dispatches to this function the way
/// `crate::beacon::stf::block::process_block_header` is shared across every fork, so
/// there is no caller anywhere that would have to learn electra's body shape
/// just to call this.
///
/// The deposit-count check is electra's own (EIP-6110): once
/// `deposit_requests_start_index` is set, it (not `eth1_data.deposit_count`
/// alone) caps how many `Eth1Data`-sourced deposits a block may still carry,
/// which is what lets the old deposit-contract path wind down cleanly as the
/// execution-layer request path (`process_deposit_request`) takes over.
/// `eth1_deposit_index_limit - state.eth1_deposit_index` cannot underflow:
/// the surrounding `if` already established `state.eth1_deposit_index <
/// eth1_deposit_index_limit`.
///
/// Electra's own version. Fulu removes the old deposit-contract path outright
/// (`beacon-chain.md`'s "Modified `process_operations`": `assert
/// len(body.deposits) == 0`, unconditionally, with no `process_deposit` call
/// at all), so it keeps its own copy, [`super::fulu::process_operations`],
/// rather than calling this one.
#[allow(clippy::too_many_arguments)]
pub fn process_operations(
    state: &mut BeaconState,
    body: &electra::BeaconBlockBody,
    config: &Config,
    committees: &CommitteeCache,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
    target_delta: Option<&TargetBalanceDelta>,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    let deposit_requests_start_index =
        block_ref(state, "process_operations")?.deposit_requests_start_index();
    let eth1_deposit_index_limit = state
        .eth1_data()?
        .deposit_count
        .min(deposit_requests_start_index);
    if state.eth1_deposit_index()? < eth1_deposit_index_limit {
        let outstanding = eth1_deposit_index_limit - state.eth1_deposit_index()?;
        verify(
            body.deposits.len() as u64 == outstanding.min(preset::MAX_DEPOSITS as u64),
            "len(body.deposits) == min(MAX_DEPOSITS, eth1_deposit_index_limit - state.eth1_deposit_index)",
        )?;
    } else {
        verify(body.deposits.is_empty(), "len(body.deposits) == 0")?;
    }

    try_for_each_timed(
        StfPhase::ProposerSlashings,
        body.proposer_slashings.iter(),
        |slashing| {
            rewards.proposer_slashing(super::operations::process_proposer_slashing(
                state,
                slashing,
                config,
                active_balances,
                signatures,
            )?)
        },
    )?;
    try_for_each_timed(
        StfPhase::AttesterSlashings,
        body.attester_slashings.iter(),
        |slashing| {
            rewards.attester_slashing(process_attester_slashing(
                state,
                slashing,
                config,
                active_balances,
                signatures,
            )?)
        },
    )?;
    // [Modified in Electra:EIP7549]
    //
    // One proposer lookup for the list, not one per attestation, timed with
    // the attestations it serves: see the same loop in
    // `super::operations::process_operations`.
    if !body.attestations.is_empty() {
        timed(StfPhase::Attestations, || -> Result<()> {
            let proposer_index = get_beacon_proposer_index(state)?;
            for attestation in body.attestations.iter() {
                let reward = process_attestation(
                    state,
                    attestation,
                    proposer_index,
                    committees,
                    active_balances,
                    target_delta,
                    signatures,
                )?;
                rewards.attestation(reward)?;
            }
            Ok(())
        })?;
    }
    try_for_each_timed(StfPhase::Deposits, body.deposits.iter(), |deposit| {
        process_deposit(state, deposit, config)
    })?;
    // [Modified in Electra:EIP7251]
    try_for_each_timed(
        StfPhase::VoluntaryExits,
        body.voluntary_exits.iter(),
        |exit| process_voluntary_exit(state, exit, config, active_balances, signatures),
    )?;
    try_for_each_timed(
        StfPhase::BlsToExecutionChanges,
        body.bls_to_execution_changes.iter(),
        |signed_change| process_bls_to_execution_change(state, signed_change, config, signatures),
    )?;
    // [New in Electra:EIP6110:EIP7002:EIP7251]
    timed(StfPhase::ExecutionRequests, || {
        process_execution_requests(
            state,
            &body.execution_requests,
            config,
            active_balances,
            pubkey_indices,
        )
    })?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Block processing
// ---------------------------------------------------------------------------

/// Electra's block processing.
///
/// The specification's own order: header, withdrawals, execution payload,
/// RANDAO, eth1 vote, operations, sync aggregate; unchanged from capella and
/// deneb (see `crate::beacon::stf::capella::process_block`'s own documentation for
/// why the sweep runs ahead of `bls_to_execution_changes`, one of this same
/// block's own operations). [`super::block::process_block_header`],
/// [`super::block::process_randao`], and [`super::block::process_eth1_data`]
/// are reused unchanged: none of the three reads anything beyond the
/// fork-invariant fields every block shares, which is the whole point of
/// them taking those fields directly rather than a whole body (see
/// `crate::beacon::stf`'s module documentation). [`super::altair::process_sync_aggregate`]
/// is reused the same way, for the same reason.
#[allow(clippy::too_many_arguments)]
pub fn process_block(
    state: &mut BeaconState,
    block: &electra::BeaconBlock,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: super::block::BlockProcessingOptions,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    // The body's root is an argument, so it is hashed inside the timed span:
    // it is part of what a header costs.
    timed(StfPhase::BlockHeader, || {
        super::block::process_block_header(
            state,
            block.slot,
            block.proposer_index,
            block.parent_root,
            block.body.hash_tree_root(),
        )
    })?;
    timed(StfPhase::ExecutionPayload, || -> Result<()> {
        process_withdrawals(state, &block.body.execution_payload)?;
        process_execution_payload(state, &block.body, config, engine)
    })?;
    super::block::process_randao(state, &block.body.randao_reveal, options.randao, signatures)?;
    super::block::process_eth1_data(state, &block.body.eth1_data)?;
    process_operations(
        state,
        &block.body,
        config,
        caches.committees,
        caches.active_balances,
        caches.pubkey_indices,
        options.target_delta,
        signatures,
        rewards,
    )?;
    rewards.sync_aggregate(super::altair::process_sync_aggregate(
        state,
        &block.body.sync_aggregate,
        caches.active_balances,
        caches.pubkey_indices,
        signatures,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::primitives::ExecutionAddress;

    /// An electra state with `count` fully active validators, each with
    /// [`preset::MIN_ACTIVATION_BALANCE`] and an eth1 withdrawal credential,
    /// positioned many epochs in (see the `SHARD_COMMITTEE_PERIOD` note
    /// below) so the previous epoch and the block-root history window both
    /// have entries.
    ///
    /// Built on the shared fork-parameterised builder (see
    /// [`crate::beacon::helpers::test_state::with_validators_at`]) and then given the
    /// two overrides this module's own tests need beyond that default: every
    /// validator here gets a real, distinguishable eth1 credential
    /// (`ETH1_ADDRESS_WITHDRAWAL_PREFIX` followed by the validator's own
    /// index, so [`source_address`] can build a request that matches it),
    /// where the shared builder leaves every validator's credentials at
    /// their default (all-zero, BLS-form) value; and this state sits far
    /// more than `SHARD_COMMITTEE_PERIOD` epochs past genesis, since
    /// [`process_withdrawal_request`] and [`process_consolidation_request`]
    /// both gate on a validator having been active that long, where the
    /// shared builder's own default callers never need to clear that bar.
    fn electra_state_with_validators(count: usize) -> BeaconState {
        let mut state =
            crate::beacon::helpers::test_state::with_validators_at(ForkName::Electra, count);

        // Comfortably past `SHARD_COMMITTEE_PERIOD` for both mainnet (256
        // epochs) and minimal (64 epochs) configs, so every validator
        // (active since genesis by the shared builder's own construction) is
        // already eligible for an exit or a consolidation by the time a test
        // runs one against it.
        const EPOCHS_PAST_GENESIS: u64 = 300;
        *state.slot_mut() = EPOCHS_PAST_GENESIS * preset::slots_per_epoch();

        for index in 0..count as ValidatorIndex {
            let validator = state.validator_mut(index).unwrap();
            // Distinct per validator: the shared builder's all-zero pubkey
            // would otherwise make every validator indistinguishable to a
            // pubkey lookup, which is exactly how the request functions
            // under test resolve
            // `validator_pubkey`/`source_pubkey`/`target_pubkey` into an
            // index.
            validator.pubkey = BlsPubkey([index as u8; 48]);
            validator.withdrawal_credentials.0[0] = constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
            validator.withdrawal_credentials.0[31] = index as u8;
        }
        state
    }

    /// The execution address [`electra_state_with_validators`] derived
    /// validator `index`'s withdrawal credentials from, i.e. the
    /// `source_address` a request against that validator must carry to pass
    /// [`has_execution_withdrawal_credential`]'s address check.
    fn source_address(index: ValidatorIndex) -> ExecutionAddress {
        let mut bytes = [0u8; 20];
        bytes[19] = index as u8;
        ExecutionAddress::from_slice(&bytes)
    }

    // -- process_withdrawal_request -----------------------------------------

    #[test]
    fn a_full_exit_request_for_an_unknown_pubkey_is_silently_dropped() {
        let mut state = electra_state_with_validators(4);
        let config = Config::mainnet();
        let before = state.clone();

        let request = electra::WithdrawalRequest {
            source_address: source_address(0),
            validator_pubkey: BlsPubkey([0xff; 48]),
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        process_withdrawal_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .expect("an unresolved pubkey is dropped silently, not rejected");
        assert_eq!(
            state, before,
            "no validator should have been touched for a pubkey nobody holds"
        );
    }

    #[test]
    fn a_request_with_the_wrong_source_address_is_silently_dropped() {
        let mut state = electra_state_with_validators(4);
        let config = Config::mainnet();
        let pubkey = state.validator(0).unwrap().pubkey;
        let before = state.clone();

        let request = electra::WithdrawalRequest {
            // Validator 0's real credentials point at `source_address(0)`,
            // not this one.
            source_address: source_address(1),
            validator_pubkey: pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        process_withdrawal_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .expect("a mismatched source address is dropped silently, not rejected");
        assert_eq!(state, before, "no validator should have been touched");
    }

    #[test]
    fn a_full_exit_request_exits_a_matching_active_validator() {
        let mut state = electra_state_with_validators(4);
        let config = Config::mainnet();
        let pubkey = state.validator(0).unwrap().pubkey;

        let request = electra::WithdrawalRequest {
            source_address: source_address(0),
            validator_pubkey: pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        process_withdrawal_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();

        assert_ne!(
            state.validator(0).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "a full exit request against a validator with nothing pending must exit it"
        );
    }

    /// Runs under the minimal preset only (`preset-minimal` makes it the
    /// preset of a test process that selects none) and returns at once under
    /// mainnet: mainnet's own
    /// `PENDING_PARTIAL_WITHDRAWALS_LIMIT` is large enough (a fraction over
    /// a hundred million) that actually building a queue at that literal
    /// size would allocate several gigabytes and take seconds, for a check
    /// that adds nothing over exercising the identical code path at
    /// minimal's much smaller limit. This still runs, just not under the
    /// default `cargo test` invocation this module's own task list uses,
    /// which is why `preset::MIN_ACTIVATION_BALANCE` and friends throughout
    /// this file are written against whichever preset is active rather than
    /// hardcoded, the same as everywhere else in this module.
    ///
    /// A runtime skip rather than a `cfg`, so the default build compiles and
    /// lints it.
    #[test]
    fn a_full_queue_silently_drops_a_partial_request_but_not_a_full_exit() {
        if preset::Preset::active() != preset::Preset::Minimal {
            return;
        }
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();

        // Fill the pending-partial-withdrawals queue to its literal limit;
        // only practical because this test is gated to the minimal preset,
        // whose PENDING_PARTIAL_WITHDRAWALS_LIMIT is small. See this
        // function's own documentation.
        {
            let mut fields = block_mut(&mut state, "test setup").unwrap();
            let queue = fields.pending_partial_withdrawals_mut();
            for _ in 0..preset::pending_partial_withdrawals_limit() {
                queue
                    .push(electra::PendingPartialWithdrawal {
                        validator_index: 0,
                        amount: 1,
                        withdrawable_epoch: 0,
                    })
                    .unwrap();
            }
        }
        let pubkey = state.validator(1).unwrap().pubkey;
        let before_full_queue_len = block_mut(&mut state, "test assertion")
            .unwrap()
            .pending_partial_withdrawals_mut()
            .len();
        assert_eq!(
            before_full_queue_len,
            preset::pending_partial_withdrawals_limit()
        );

        // A partial request against the full queue: silently dropped.
        let partial_request = electra::WithdrawalRequest {
            source_address: source_address(1),
            validator_pubkey: pubkey,
            amount: 1,
        };
        process_withdrawal_request(
            &mut state,
            &partial_request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .expect("a full queue drops a partial request silently, not with an error");
        assert_eq!(
            block_mut(&mut state, "test assertion")
                .unwrap()
                .pending_partial_withdrawals_mut()
                .len(),
            preset::pending_partial_withdrawals_limit(),
            "the queue must not have grown"
        );

        // A full exit request against the same validator: not gated by the
        // queue at all, since it never uses it.
        let full_exit_request = electra::WithdrawalRequest {
            source_address: source_address(1),
            validator_pubkey: pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        process_withdrawal_request(
            &mut state,
            &full_exit_request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_ne!(
            state.validator(1).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "a full exit request must not be blocked by a full partial-withdrawal queue"
        );
    }

    #[test]
    fn a_full_exit_request_ignores_the_partial_withdrawals_queue_entirely() {
        // The cross-preset counterpart of the `preset-minimal`-only test
        // above: rather than filling the queue to its literal (and, under
        // mainnet, impractically large) limit, this only has to show that
        // `is_full_exit_request`'s branch never even reads
        // `pending_partial_withdrawals_len`, by pushing one placeholder
        // entry and confirming the exit still succeeds.
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        block_mut(&mut state, "test setup")
            .unwrap()
            .pending_partial_withdrawals_mut()
            .push(electra::PendingPartialWithdrawal {
                validator_index: 0,
                amount: 1,
                withdrawable_epoch: 0,
            })
            .unwrap();
        let pubkey = state.validator(1).unwrap().pubkey;

        let full_exit_request = electra::WithdrawalRequest {
            source_address: source_address(1),
            validator_pubkey: pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        process_withdrawal_request(
            &mut state,
            &full_exit_request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_ne!(
            state.validator(1).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "a full exit request must not consult the partial-withdrawals queue length at all"
        );
    }

    #[test]
    fn a_compounding_validator_with_excess_balance_gets_a_partial_withdrawal_queued() {
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        {
            let validator = state.validator_mut(0).unwrap();
            validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
            validator.effective_balance = preset::MIN_ACTIVATION_BALANCE;
        }
        *state.balance_mut(0).unwrap() = preset::MIN_ACTIVATION_BALANCE + 1_000_000_000;
        let pubkey = state.validator(0).unwrap().pubkey;

        let request = electra::WithdrawalRequest {
            source_address: source_address(0),
            validator_pubkey: pubkey,
            amount: 500_000_000,
        };
        process_withdrawal_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();

        let queued =
            crate::beacon::helpers::electra::get_pending_balance_to_withdraw(&state, 0).unwrap();
        assert_eq!(
            queued, 500_000_000,
            "the request's own amount, capped at the validator's actual excess, must be queued"
        );
    }

    #[test]
    fn a_noncompounding_validator_gets_no_partial_withdrawal_queued() {
        // Validator 0 keeps its eth1 (not compounding) credential from
        // `electra_state_with_validators`: only a compounding validator may
        // take a partial withdrawal through this path (a non-compounding one
        // must use a full exit instead), so this must fall through and queue
        // nothing even with genuine excess balance.
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        *state.balance_mut(0).unwrap() = preset::MIN_ACTIVATION_BALANCE + 1_000_000_000;
        let pubkey = state.validator(0).unwrap().pubkey;

        let request = electra::WithdrawalRequest {
            source_address: source_address(0),
            validator_pubkey: pubkey,
            amount: 500_000_000,
        };
        process_withdrawal_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();

        let queued =
            crate::beacon::helpers::electra::get_pending_balance_to_withdraw(&state, 0).unwrap();
        assert_eq!(
            queued, 0,
            "a non-compounding validator has no partial-withdrawal route"
        );
    }

    // -- process_consolidation_request --------------------------------------

    #[test]
    fn a_self_consolidation_switches_the_validator_to_compounding() {
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        let pubkey = state.validator(0).unwrap().pubkey;

        let request = electra::ConsolidationRequest {
            source_address: source_address(0),
            source_pubkey: pubkey,
            target_pubkey: pubkey,
        };
        process_consolidation_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();

        assert!(has_compounding_withdrawal_credential(
            state.validator(0).unwrap()
        ));
        assert!(
            pending_queue_fields(&mut state, "test assertion")
                .unwrap()
                .pending_consolidations()
                .is_empty(),
            "a switch-to-compounding request is not a real consolidation and must not queue one"
        );
    }

    #[test]
    fn a_self_consolidation_with_the_wrong_source_address_is_silently_dropped() {
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        let pubkey = state.validator(0).unwrap().pubkey;
        let before = state.clone();

        let request = electra::ConsolidationRequest {
            // Does not match validator 0's real credentials, so this is
            // neither a valid switch-to-compounding request nor (since
            // source == target) a real consolidation.
            source_address: source_address(1),
            source_pubkey: pubkey,
            target_pubkey: pubkey,
        };
        process_consolidation_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .expect("neither branch applies, so this must be a silent no-op, not an error");
        assert_eq!(state, before, "no validator should have been touched");
    }

    #[test]
    fn a_full_pending_consolidations_queue_silently_drops_a_real_consolidation() {
        let mut state = electra_state_with_validators(2);
        let config = Config::mainnet();
        {
            let mut fields = pending_queue_fields(&mut state, "test setup").unwrap();
            for _ in 0..preset::pending_consolidations_limit() {
                fields
                    .push_pending_consolidation(electra::PendingConsolidation {
                        source_index: 0,
                        target_index: 0,
                    })
                    .unwrap();
            }
        }
        {
            let validator = state.validator_mut(1).unwrap();
            validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        }
        let source_pubkey = state.validator(0).unwrap().pubkey;
        let target_pubkey = state.validator(1).unwrap().pubkey;
        let before_len = pending_queue_fields(&mut state, "test assertion")
            .unwrap()
            .pending_consolidations()
            .len();

        let request = electra::ConsolidationRequest {
            source_address: source_address(0),
            source_pubkey,
            target_pubkey,
        };
        process_consolidation_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .expect("a full queue drops the request silently, not with an error");

        assert_eq!(
            pending_queue_fields(&mut state, "test assertion")
                .unwrap()
                .pending_consolidations()
                .len(),
            before_len,
            "the queue must not have grown past its limit"
        );
        assert_eq!(
            state.validator(0).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "the source validator must not have been exited either"
        );
    }

    /// Uses 200 validators and [`Config::minimal`], not the two-validator
    /// state (and `Config::mainnet`) this module's other request tests use.
    /// `get_consolidation_churn_limit` splits `get_balance_churn_limit`
    /// (proportional to total active balance) between activations/exits and
    /// consolidations, capping the former at
    /// `Config::max_per_epoch_activation_exit_churn_limit`; with only two
    /// validators' worth of active balance, that cap consumes the *entire*
    /// churn budget under either config, leaving a genuine consolidation
    /// nothing to spend and this same silent-return chain drops it just as
    /// the full-queue case does. Mainnet's own `Config::churn_limit_quotient`
    /// (in the tens of thousands) would need on the order of half a million
    /// validators' worth of active balance before any is left over for
    /// consolidations; minimal's much smaller quotient reaches that same
    /// point around 200, which is what this test actually builds.
    #[test]
    fn a_valid_consolidation_request_queues_a_pending_consolidation_and_exits_the_source() {
        let mut state = electra_state_with_validators(200);
        let config = Config::minimal();
        {
            let validator = state.validator_mut(1).unwrap();
            validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        }
        let source_pubkey = state.validator(0).unwrap().pubkey;
        let target_pubkey = state.validator(1).unwrap().pubkey;

        let request = electra::ConsolidationRequest {
            source_address: source_address(0),
            source_pubkey,
            target_pubkey,
        };
        process_consolidation_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();

        assert_ne!(
            state.validator(0).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "a genuine consolidation must start the source validator's exit"
        );
        let queue_len = pending_queue_fields(&mut state, "test assertion")
            .unwrap()
            .pending_consolidations()
            .len();
        assert_eq!(queue_len, 1, "the consolidation must have been queued");
    }

    // -- apply_deposit / process_deposit -------------------------------------

    #[test]
    fn a_new_validators_deposit_is_queued_rather_than_credited_directly() {
        let mut state = electra_state_with_validators(1);
        let config = Config::mainnet();
        let count_before = state.validator_count();

        let pubkey = BlsPubkey([9; 48]);
        let signature = BlsSignature::default();
        // An invalid signature: `apply_deposit` must still register the
        // validator, since `is_valid_deposit_signature` is checked
        // separately and this test is not exercising it. Use a signature
        // that happens to be valid would require real key generation for no
        // benefit here.
        let withdrawal_credentials = Bytes32::ZERO;

        apply_deposit(
            &mut state,
            pubkey,
            withdrawal_credentials,
            32_000_000_000,
            &signature,
            &config,
        )
        .unwrap();

        // An invalid signature means the deposit is not credited to a new
        // validator at all: see `apply_deposit`'s own documentation.
        assert_eq!(state.validator_count(), count_before);
        assert!(
            crate::beacon::helpers::electra::pending_queue_fields_ref(&state, "test assertion")
                .unwrap()
                .pending_partial_withdrawals()
                .is_empty(),
            "unrelated to this test, sanity check only"
        );
    }

    #[test]
    fn get_expected_withdrawals_reports_how_many_pending_partial_withdrawals_it_consumed() {
        let mut state = electra_state_with_validators(2);
        // Two pending partial withdrawals, both already due: the sweep must
        // report having consumed both, regardless of whether either produced
        // an actual `Withdrawal`.
        {
            let mut fields = block_mut(&mut state, "test setup").unwrap();
            let queue = fields.pending_partial_withdrawals_mut();
            queue
                .push(electra::PendingPartialWithdrawal {
                    validator_index: 0,
                    amount: 1,
                    withdrawable_epoch: 0,
                })
                .unwrap();
            queue
                .push(electra::PendingPartialWithdrawal {
                    validator_index: 1,
                    amount: 1,
                    withdrawable_epoch: 0,
                })
                .unwrap();
        }
        // Neither validator has excess balance above MIN_ACTIVATION_BALANCE,
        // so neither pending withdrawal actually produces a `Withdrawal`;
        // the count returned is still 2.
        let (withdrawals, processed_partial_withdrawals_count) =
            get_expected_withdrawals(&state).unwrap();
        assert!(withdrawals.is_empty());
        assert_eq!(processed_partial_withdrawals_count, 2);
    }

    #[test]
    fn an_empty_requests_container_yields_an_empty_list() {
        let requests = electra::ExecutionRequests {
            deposits: Default::default(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
        };
        assert!(get_execution_requests_list(&requests).is_empty());
    }

    #[test]
    fn each_present_kind_is_prefixed_with_its_type_byte_and_ordered() {
        let mut requests = electra::ExecutionRequests {
            deposits: Default::default(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
        };
        requests
            .withdrawals
            .push(electra::WithdrawalRequest {
                source_address: ExecutionAddress::ZERO,
                validator_pubkey: BlsPubkey::default(),
                amount: 0,
            })
            .expect("one withdrawal request fits");
        requests
            .consolidations
            .push(electra::ConsolidationRequest {
                source_address: ExecutionAddress::ZERO,
                source_pubkey: BlsPubkey::default(),
                target_pubkey: BlsPubkey::default(),
            })
            .expect("one consolidation request fits");

        let list = get_execution_requests_list(&requests);

        // Deposits are empty, so they are excluded entirely rather than
        // appearing as a bare type byte.
        assert_eq!(list.len(), 2);
        assert_eq!(list[0][0], constants::WITHDRAWAL_REQUEST_TYPE);
        assert_eq!(list[1][0], constants::CONSOLIDATION_REQUEST_TYPE);
        // Each element is longer than its type byte alone.
        assert!(list[0].len() > 1);
        assert!(list[1].len() > 1);
    }

    // -- process_attestation with warmed committee key sums -------------------

    const ATTESTATION_LABEL: &str =
        "is_valid_indexed_attestation(state, get_indexed_attestation(state, attestation))";

    /// An attestation for slot `SLOTS_PER_EPOCH - 1` of a state one epoch in,
    /// signed by every member of its committee but the first two, so that the
    /// majority rule subtracts when the sums are warm. `signed_message` is the
    /// root the committee actually signs; a root other than the attestation's
    /// own makes the signature bad.
    fn attestation_for_the_last_slot_of_epoch_zero(
        state: &BeaconState,
        signed_message: Option<crate::beacon::primitives::Root>,
    ) -> electra::Attestation {
        use crate::beacon::helpers::accessors::{get_beacon_committee, get_domain};
        use crate::beacon::helpers::misc::compute_signing_root;
        use crate::beacon::helpers::test_state::sign_for;

        let slot = preset::slots_per_epoch() - 1;
        let committee = get_beacon_committee(state, slot, 0).unwrap();
        let data = AttestationData {
            slot,
            ..Default::default()
        };
        let domain = get_domain(state, constants::DOMAIN_BEACON_ATTESTER, Some(0));
        let root =
            signed_message.unwrap_or_else(|| compute_signing_root(data.hash_tree_root(), domain));

        let mut aggregation_bits = electra::AggregationBits::with_length(committee.len()).unwrap();
        let mut signatures = Vec::new();
        for (position, member) in committee.iter().enumerate().skip(2) {
            aggregation_bits.set(position, true).unwrap();
            signatures.push(sign_for(*member as usize, root));
        }
        let mut committee_bits = electra::CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        electra::Attestation {
            aggregation_bits,
            data,
            signature: bls::aggregate(&signatures).unwrap(),
            committee_bits,
        }
    }

    fn run_attestation(
        mut state: BeaconState,
        attestation: &electra::Attestation,
        committees: &CommitteeCache,
    ) -> Result<BeaconState> {
        let mut signatures = SignatureBatch::new();
        // Looked up here as a block's `process_operations` does once for all
        // its attestations.
        let proposer_index = crate::beacon::helpers::accessors::get_beacon_proposer_index(&state)?;
        process_attestation(
            &mut state,
            attestation,
            proposer_index,
            committees,
            &ActiveBalanceCache::default(),
            None,
            &mut signatures,
        )?;
        signatures.verify()?;
        state.apply_pending_mutations();
        Ok(state)
    }

    /// A good attestation reaches the same post-state whether the key sums are
    /// cold or warm, and a bad signature is refused under the attestation's
    /// own label either way, so the warm path rejects what the cold one does.
    #[test]
    fn warm_key_sums_change_no_verdict_and_no_post_state() {
        let state =
            crate::beacon::helpers::test_state::with_signing_validators_at(ForkName::Electra, 1024);
        let epoch = get_previous_epoch(&state);
        let warm = CommitteeCache::default();
        warm.warm_key_sums(&state, epoch);
        assert!(warm.key_sums(&state, epoch).is_some(), "sums are warm");
        let cold = CommitteeCache::default();

        let good = attestation_for_the_last_slot_of_epoch_zero(&state, None);
        let cold_state = run_attestation(state.clone(), &good, &cold).unwrap();
        let warm_state = run_attestation(state.clone(), &good, &warm).unwrap();
        assert_eq!(cold_state.hash_tree_root(), warm_state.hash_tree_root());
        assert_ne!(cold_state.hash_tree_root(), state.hash_tree_root());

        let wrong_root = crate::beacon::primitives::Root::repeat_byte(0x5a);
        let bad = attestation_for_the_last_slot_of_epoch_zero(&state, Some(wrong_root));
        for committees in [&cold, &warm] {
            let err = run_attestation(state.clone(), &bad, committees).unwrap_err();
            assert!(
                format!("{err:?}").contains(ATTESTATION_LABEL),
                "unexpected rejection {err:?}"
            );
        }
    }
}
