//! The `operations` runner.
//!
//! Each case holds a `pre` state, one operation, and a `post` state. The absence
//! of `post` is the assertion: the operation must be rejected, and a run that
//! accepts it fails. That makes this suite the crate's main check that invalid
//! input is refused rather than absorbed, so the "expected rejection" path gets
//! as much attention here as the success path.
//!
//! The handler names the operation, and the operation's file is named after the
//! handler, except `block_header` (a whole block), `execution_payload` (a whole
//! body, since checking a payload needs the block's blob commitments and, for
//! deneb on, occasionally the version raising that count), and `withdrawals`
//! (a bare `ExecutionPayload`, since the sweep needs nothing else from the
//! body) and `bls_to_execution_change` (named `address_change` in the fixture
//! tree).
//!
//! Unlike [`super::sanity`], which runs whole blocks through
//! [`ethlambda_state_transition::beacon::stf::state_transition`], this calls each operation's own
//! function directly, so nothing here can lean on `process_block`'s per-fork
//! dispatch: every handler that changed shape or behavior between forks has to
//! be routed to the right function by hand, keyed on [`Case::fork`]. Each
//! routing decision below is justified by a "Modified" or "New" marker in the
//! pinned specification's own table of contents for that fork, not by
//! inspection of this crate's source; a handler with no such marker for a
//! given fork keeps calling whichever earlier fork's function last introduced
//! or changed it.
//!
//! - `proposer_slashing` needs no routing at all: no fork's specification
//!   lists a modified `process_proposer_slashing`, so phase0's function
//!   serves every fork. Gloas's clearing of the slashed proposer's
//!   `BuilderPendingPayment`s (EIP-7732) lives in `slash_validator` since
//!   consensus-specs #5719, which every fork's copy reaches.
//! - `attester_slashing` and `deposit` need no *function* routing through
//!   deneb (neither fork's specification lists either as modified before
//!   electra), but `attester_slashing`'s container does change shape at
//!   electra (see below), and electra's own specification lists both
//!   `process_attester_slashing` (transcribed against the new container, not
//!   behaviorally different) and `process_deposit` (behaviorally different:
//!   a deposit is queued rather than credited) as its own functions from
//!   there on. `attester_slashing`'s container changes shape again at gloas
//!   (EIP-7688's unbounded `AttestingIndices`), so gloas gets its own
//!   transcription too, not behaviorally different either.
//! - `attestation` needs both. The container
//!   ([`phase0::Attestation`]) is the one phase0, altair, bellatrix, capella,
//!   and deneb all share, and [`electra::Attestation`] (EIP-7549's committee
//!   bitfield) takes over at electra. *How* an attestation is scored changes
//!   twice more within that container-stable range: phase0 defers to the
//!   epoch boundary ([`operations::process_attestation`]), altair scores it
//!   immediately ([`altair_stf::process_attestation`]) and that version
//!   serves bellatrix and capella too since neither fork's specification
//!   modifies it again, and deneb widens the inclusion window and the
//!   timely-target condition (EIP-7045) with its own version
//!   ([`deneb_stf::process_attestation`]). Calling an earlier fork's version
//!   on a later case would not even fail loudly in every instance, since it
//!   would return [`ethlambda_state_transition::beacon::Error::UnsupportedForFork`] only where
//!   the two forks' state shapes actually differ, which is still a rejection,
//!   just not the one the fixture is testing for. Gloas reshapes the
//!   container a third time (EIP-7688) and modifies the function again
//!   (EIP-7732's `parent_slot` argument, read from the case's own `meta.yaml`
//!   since it is not part of the operation file itself, and the
//!   builder-payment weight accounting), so it gets its own arm and its own
//!   function too, called [`gloas_stf::process_attestation`] rather than
//!   [`electra_stf::process_attestation`].
//! - `voluntary_exit` changes twice after phase0: deneb pins the signature to
//!   a fixed fork version for EIP-7044, and electra adds a
//!   pending-partial-withdrawal check and swaps in electra's own
//!   exit-queue accounting for EIP-7251. Neither fulu's nor gloas's own
//!   specification lists a further change, so electra's function serves both;
//!   `voluntary_exit_churn` is a second fixture handler gloas ships with the
//!   same operation file and the same processing call, exercising exit-queue
//!   churn scenarios specifically, so it routes identically.
//! - `block_header`'s file is a whole `BeaconBlock`, and that type is
//!   different per fork (altair's carries a `sync_aggregate` its body root
//!   folds in, bellatrix's an execution payload on top of that, and so on;
//!   gloas's drops the payload entirely in favor of a builder's bid).
//!   [`block::process_block_header`] itself takes only the four
//!   fork-invariant fields a header needs, not a block, precisely so this
//!   runner (and every per-fork `process_block_*` driver) can decode with the
//!   fork's own concrete type and still call one shared function.
//! - `sync_aggregate` is new in altair, with no phase0 case, and no later
//!   fork's specification, gloas included, ever lists a modified version of
//!   it, so it needs no fork match at all: `sync_aggregate` is byte-for-byte
//!   the same field on every state and body from altair on.
//! - `execution_payload` is new in bellatrix and its specification lists a
//!   modified version at every fork from capella on: capella and later drop
//!   the still-mid-merge-transition check, deneb folds in the blob
//!   commitment count, electra reads a different configuration field for
//!   that same count, and fulu reads a schedule instead of a fixed field.
//!   Five forks, five distinct functions, none reusable for another fork's
//!   case.
//! - `bls_to_execution_change` and `withdrawals` are both new in capella.
//!   `bls_to_execution_change` is never listed as modified again, gloas
//!   included: its function reads and writes only fork-invariant fields
//!   (the validator registry, genesis validators root), so capella's own
//!   serves every later fork too, with no fork match needed. `withdrawals` is
//!   listed as modified once more, at electra (EIP-7251's partial-withdrawal
//!   queue); deneb's own specification lists no change to it at all, so
//!   deneb's copy exists only to hold a differently-typed `payload` parameter,
//!   not different logic.
//! - `consolidation_request`, `deposit_request`, and `withdrawal_request` are
//!   all new in electra, alongside `withdrawals`, `process_attestation`,
//!   `process_deposit`, and `process_voluntary_exit`. Fulu's specification
//!   lists `consolidation_request`, `withdrawal_request`, `withdrawals`,
//!   `process_attestation`, and `process_voluntary_exit` as unmodified, so
//!   electra's functions serve fulu's cases for those five too, and it lists
//!   `process_deposit` as removed outright rather than modified (no release
//!   through beta.6 ships fulu `operations/deposit` fixtures, so that arm is
//!   untested either way). `deposit_request` is the one exception with a genuine fulu-only
//!   function: it drops the statement that sets
//!   `deposit_requests_start_index`, since fulu retires the eth1-bridge
//!   deposit mechanism outright (`fulu_stf::process_deposit_request`'s own
//!   doc).
//! - `execution_payload_bid` and `parent_execution_payload` are new in gloas,
//!   the block's binding commitment to a builder's payload and the next
//!   block's processing of the previous one (EIP-7732); neither exists on any
//!   earlier fork. `withdrawals` is modified again at gloas, and this time the
//!   fixture's own operation file changes too: gloas's own
//!   `process_withdrawals(state)` takes no payload at all (withdrawals are now
//!   deterministic from the state alone), so unlike every earlier fork's arm
//!   this one reads no `<input-name>` file and calls `gloas_stf::process_withdrawals`
//!   with only the state.
//! - `payload_attestation` is new in gloas too, the payload timeliness
//!   committee's vote on whether the *previous* slot's payload showed up on
//!   time; no earlier fork has anything to route away from. `execution_payload`
//!   must not appear for gloas at all: a block no longer carries an embedded
//!   payload for this handler's own `process_execution_payload` family to
//!   check, so its Gloas arm returns an error naming the handler rather than
//!   silently falling through to `unhandled operation`.
use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::config::Config;
use ethlambda_state_transition::beacon::containers::{
    BeaconState, altair, bellatrix, capella, deneb, eip8483, electra, gloas, heze, phase0, pq,
    shared,
};
use ethlambda_state_transition::beacon::helpers::accessors::{
    ActiveBalanceCache, CommitteeCache, PubkeyIndexCache, get_beacon_proposer_index,
};
use ethlambda_state_transition::beacon::primitives::{HashTreeRoot as _, Slot};
use ethlambda_state_transition::beacon::stf::altair as altair_stf;
use ethlambda_state_transition::beacon::stf::bellatrix as bellatrix_stf;
use ethlambda_state_transition::beacon::stf::capella as capella_stf;
use ethlambda_state_transition::beacon::stf::deneb as deneb_stf;
use ethlambda_state_transition::beacon::stf::eip8483 as eip8483_stf;
use ethlambda_state_transition::beacon::stf::electra as electra_stf;
use ethlambda_state_transition::beacon::stf::fulu as fulu_stf;
use ethlambda_state_transition::beacon::stf::gloas as gloas_stf;
use ethlambda_state_transition::beacon::stf::heze as heze_stf;
use ethlambda_state_transition::beacon::stf::pq as pq_stf;
use ethlambda_state_transition::beacon::stf::signatures::SignatureBatch;
use ethlambda_state_transition::beacon::stf::{ExecutionEngine, block, operations};
use libtest_mimic::{Failed, Trial};

use super::{Case, collect_all_handlers, lean_is_not_a_fixture_fork, preset};

/// The `{execution_valid: bool}` an `execution_payload` case ships alongside
/// its block, standing in for whatever a real execution client would have
/// answered. See [`ExecutionEngine`]'s own documentation for why this crate
/// collapses that whole interface to one boolean.
#[derive(serde::Deserialize)]
struct ExecutionYaml {
    execution_valid: bool,
}

/// The `{parent_slot: int}` a gloas `attestation` case's own `meta.yaml`
/// carries: the parent block's slot, an extra input
/// [`gloas_stf::process_attestation`] needs that no earlier fork's version
/// does (EIP-7732's payload-availability bit).
#[derive(serde::Deserialize)]
struct AttestationMeta {
    parent_slot: Slot,
}

/// Applies one operation to the case's pre-state.
///
/// Returns the post-state on success. Anything the crate rejects comes back as an
/// error, which the caller compares against whether the case has a `post`.
fn apply(
    handler: &str,
    case: &Case,
    state: &mut BeaconState,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<(), String> {
    // Every signature an operation defers is checked once the operation has
    // run, which is how a block's own driver treats them: a case whose only
    // defect is a bad signature is still rejected, only later.
    //
    // The closure turns `run`'s nesting inside out. The crate's own `Err` is
    // the closure's error, which skips the batch as a block's driver does. A
    // case no handler covers ran nothing, so it passes through the batch
    // (empty, so it verifies) as the closure's `Ok(Err(..))`, and the last
    // step hands that error back.
    SignatureBatch::deferred(|signatures| {
        match run(handler, case, state, config, committees, signatures) {
            Ok(verdict) => verdict.map(Ok),
            Err(unhandled) => Ok(Err(unhandled)),
        }
    })
    .map_err(|err| format!("{err:?}"))
    .and_then(|handled| handled)
}

/// [`apply`]'s dispatch, pushing every deferred signature into `signatures`.
/// The outer `Err` is a case no handler here covers; the inner result is the
/// crate's own verdict.
fn run(
    handler: &str,
    case: &Case,
    state: &mut BeaconState,
    config: &Config,
    committees: &CommitteeCache,
    signatures: &mut SignatureBatch,
) -> Result<Result<(), ethlambda_state_transition::beacon::Error>, String> {
    // `committees` is only read by the `attestation` handler. The caller owns
    // it so that an electra-or-later attestation can be run once with a cold
    // cache and once with a warmed one; see [`trials`].
    let active_balances = ActiveBalanceCache::default();
    let pubkey_indices = PubkeyIndexCache::default();
    let outcome = match handler {
        // Every fork's own `BeaconBlock` carries a different concrete body
        // (altair's adds a sync aggregate, bellatrix's an execution payload,
        // and so on), but `process_block_header` reads only the four
        // fork-invariant fields below, so decoding with the fork's own type
        // and then handing those four fields to one shared function is all
        // this needs; see this module's own documentation.
        "block_header" => match case.fork {
            ForkName::Phase0 => {
                let block: phase0::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Altair => {
                let block: altair::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Bellatrix => {
                let block: bellatrix::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Capella => {
                let block: capella::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Deneb => {
                let block: deneb::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            // Electra and fulu share one `BeaconBlock`: fulu's specification
            // changes nothing about the block or body shape, only
            // `process_execution_payload` (see the `execution_payload` arm
            // below), so there is no `fulu::BeaconBlock` to decode.
            ForkName::Electra | ForkName::Fulu => {
                let block: electra::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            // Gloas drops the embedded execution payload (EIP-7732) but keeps
            // `process_block_header` unmodified: a `BeaconBlockHeader` never
            // carried a payload to begin with, so the four fields this shared
            // function reads are unaffected.
            ForkName::Gloas => {
                let block: gloas::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            // Heze's body drops the eth1 bridge's fields (EIP-8015) and widens
            // the parent execution requests (EIP-8483), so it decodes as its
            // own block; the four fields read here are unchanged.
            ForkName::Heze => {
                let block: heze::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Eip8483 => {
                let block: eip8483::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            ForkName::Pq => {
                let block: pq::BeaconBlock = case.ssz("block");
                block::process_block_header(
                    state,
                    block.slot,
                    block.proposer_index,
                    block.parent_root,
                    block.body.hash_tree_root(),
                )
            }
            // No `other` arm: the patterns above already cover every `ForkName`
            // there is, so a catch-all here would be dead code rather than a
            // safety net. `Lean` is covered by name for the same reason, rather
            // than swept into one; see `lean_is_not_a_fixture_fork`.
            ForkName::Lean => lean_is_not_a_fixture_fork("block_header"),
        },
        // Through fulu, `process_attestation` is handed the proposer its
        // block's `process_operations` resolves once for every attestation.
        // A case processes a single attestation outside any block, so each
        // arm looks it up itself, which is the lookup the specification's
        // own `process_attestation` makes.
        "attestation" => match case.fork {
            // Phase0 defers every attestation's reward to the epoch boundary.
            ForkName::Phase0 => {
                let attestation: phase0::Attestation = case.ssz("attestation");
                get_beacon_proposer_index(state).and_then(|proposer| {
                    operations::process_attestation(
                        state,
                        &attestation,
                        proposer,
                        config,
                        committees,
                        signatures,
                    )
                })
            }
            // Altair scores an attestation immediately instead, and neither
            // bellatrix's nor capella's specification lists a further change,
            // so altair's own function serves both.
            ForkName::Altair | ForkName::Bellatrix | ForkName::Capella => {
                let attestation: phase0::Attestation = case.ssz("attestation");
                get_beacon_proposer_index(state).and_then(|proposer| {
                    altair_stf::process_attestation(
                        state,
                        &attestation,
                        proposer,
                        committees,
                        &active_balances,
                        None,
                        signatures,
                    )
                })
            }
            // Deneb widens the inclusion window and the timely-target
            // condition (EIP-7045); the container is still phase0's.
            ForkName::Deneb => {
                let attestation: phase0::Attestation = case.ssz("attestation");
                get_beacon_proposer_index(state).and_then(|proposer| {
                    deneb_stf::process_attestation(
                        state,
                        &attestation,
                        proposer,
                        committees,
                        &active_balances,
                        None,
                        signatures,
                    )
                })
            }
            // Electra reshapes the container itself (EIP-7549's
            // `committee_bits`), and fulu's specification makes no further
            // change to either the container or the function.
            ForkName::Electra | ForkName::Fulu => {
                let attestation: electra::Attestation = case.ssz("attestation");
                get_beacon_proposer_index(state).and_then(|proposer| {
                    electra_stf::process_attestation(
                        state,
                        &attestation,
                        proposer,
                        committees,
                        &active_balances,
                        None,
                        signatures,
                    )
                })
            }
            // Gloas reshapes the container a third time (EIP-7688's unbounded
            // `AttestingIndices`) and modifies the function again (the new
            // `parent_slot` argument and the builder-payment weight
            // accounting, EIP-7732), so this reads the case's own `meta.yaml`
            // for `parent_slot` rather than only the operation file every
            // other fork's arm reads.
            // Heze keeps gloas's container and function, and so does EIP-8483.
            ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 => {
                let attestation: gloas::Attestation = case.ssz("attestation");
                let meta: AttestationMeta = case.yaml("meta");
                gloas_stf::process_attestation(
                    state,
                    &attestation,
                    meta.parent_slot,
                    committees,
                    &active_balances,
                    None,
                    signatures,
                )
            }
            // No signature: the block's `proof` covers its attestations, in
            // `process_stark`, which the operation alone does not run.
            ForkName::Pq => {
                let attestation: pq::Attestation = case.ssz("attestation");
                let meta: AttestationMeta = case.yaml("meta");
                pq_stf::process_attestation(
                    state,
                    &attestation,
                    meta.parent_slot,
                    committees,
                    &active_balances,
                    None,
                )
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("attestation"),
        },
        "attester_slashing" => match case.fork {
            // Unchanged from phase0 through deneb, container included.
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => {
                let slashing: phase0::AttesterSlashing = case.ssz("attester_slashing");
                operations::process_attester_slashing(
                    state,
                    &slashing,
                    config,
                    &active_balances,
                    signatures,
                )
            }
            // Electra's container widens the same way `Attestation`'s does
            // (see the `attestation` arm above); the function itself is not
            // behaviorally modified, only transcribed against the new type.
            // Fulu's specification changes neither.
            ForkName::Electra | ForkName::Fulu => {
                let slashing: electra::AttesterSlashing = case.ssz("attester_slashing");
                electra_stf::process_attester_slashing(
                    state,
                    &slashing,
                    config,
                    &active_balances,
                    signatures,
                )
            }
            // Gloas's container widens again (EIP-7688's unbounded
            // `AttestingIndices`); the function is still not behaviorally
            // modified, only transcribed against gloas's own type.
            // Heze keeps gloas's container and function, and so does EIP-8483.
            ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 => {
                let slashing: gloas::AttesterSlashing = case.ssz("attester_slashing");
                gloas_stf::process_attester_slashing(
                    state,
                    &slashing,
                    config,
                    &active_balances,
                    signatures,
                )
            }
            ForkName::Pq => {
                let slashing: pq::AttesterSlashing = case.ssz("attester_slashing");
                pq_stf::process_attester_slashing(state, &slashing, config, &active_balances)
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("attester_slashing"),
        },
        // `ProposerSlashing` never changes shape, container included, gloas's
        // own not excepted, and since consensus-specs #5719 neither does the
        // function: gloas's clearing of the slashed proposer's
        // `BuilderPendingPayment`s lives in `slash_validator`, which every
        // fork's copy reaches. Only PQ, whose headers are XMSS-signed (a
        // container of its own), needs a function of its own.
        "proposer_slashing" => match case.fork {
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Eip8483 => {
                let slashing: shared::ProposerSlashing = case.ssz("proposer_slashing");
                operations::process_proposer_slashing(
                    state,
                    &slashing,
                    config,
                    &active_balances,
                    signatures,
                )
            }
            ForkName::Pq => {
                let slashing: pq::ProposerSlashing = case.ssz("proposer_slashing");
                pq_stf::process_proposer_slashing(state, &slashing, config, &active_balances)
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("proposer_slashing"),
        },
        "deposit" => match case.fork {
            // The `Deposit` container never changes shape; through deneb a
            // deposit's amount is credited the moment it is processed.
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => {
                let deposit: shared::Deposit = case.ssz("deposit");
                operations::process_deposit(state, &deposit, config)
            }
            // Electra queues a deposit's amount instead of crediting it
            // directly (EIP-7251), so the epoch boundary can rate-limit
            // activation by balance rather than by validator count. Fulu's
            // specification removes `process_deposit` outright rather than
            // modifying it (`beacon-chain.md`'s "Modified `process_operations`":
            // `assert len(body.deposits) == 0`, no call at all), so this
            // fulu arm is dead in practice: no release through beta.6 ships
            // fulu `operations/deposit` fixtures. Kept rather than dropped so a
            // future fixture release that does ship one fails loudly through
            // whatever electra's function rejects it for, not silently
            // through `unhandled operation`.
            ForkName::Electra | ForkName::Fulu => {
                let deposit: shared::Deposit = case.ssz("deposit");
                electra_stf::process_deposit(state, &deposit, config)
            }
            fork @ (ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 | ForkName::Pq) => Err(
                ethlambda_state_transition::beacon::Error::UnsupportedForFork {
                    function: "deposit",
                    fork,
                },
            ),
            ForkName::Lean => lean_is_not_a_fixture_fork("deposit"),
        },
        // `voluntary_exit_churn` is a second gloas-only fixture handler
        // exercising exit-queue churn scenarios specifically; its own
        // operation file is still named `voluntary_exit.ssz_snappy`, and it
        // routes through the identical processing call, so it shares this
        // whole arm rather than getting one of its own.
        "voluntary_exit" | "voluntary_exit_churn" => match case.fork {
            // Unchanged through capella.
            ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix | ForkName::Capella => {
                let exit: shared::SignedVoluntaryExit = case.ssz("voluntary_exit");
                operations::process_voluntary_exit(state, &exit, config, signatures)
            }
            // Deneb pins the signature to `CAPELLA_FORK_VERSION` (EIP-7044),
            // so an exit signed long before it takes effect never expires
            // out from under its own signer at a later fork boundary.
            ForkName::Deneb => {
                let exit: shared::SignedVoluntaryExit = case.ssz("voluntary_exit");
                deneb_stf::process_voluntary_exit(state, &exit, config, signatures)
            }
            // Electra adds a pending-partial-withdrawal check and its own
            // balance-churn exit-queue accounting (EIP-7251); neither fulu's
            // nor gloas's specification changes it further (gloas's own churn
            // limits are read by `crate::beacon::helpers::electra::compute_exit_epoch_and_update_churn`
            // dispatching on the state's own fork, not by a gloas copy of
            // `process_voluntary_exit`; see that function's own doc).
            ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Eip8483 => {
                let exit: shared::SignedVoluntaryExit = case.ssz("voluntary_exit");
                electra_stf::process_voluntary_exit(
                    state,
                    &exit,
                    config,
                    &active_balances,
                    signatures,
                )
            }
            // The PQ fork's exits are execution-layer requests
            // (`voluntary_exit_request` below).
            ForkName::Pq => {
                return Err("voluntary_exit has no handler for fork `pq`".to_string());
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("voluntary_exit"),
        },
        // New in altair, and never listed as modified again, so this needs no
        // further fork match.
        "sync_aggregate" => {
            let sync_aggregate: altair::SyncAggregate = case.ssz("sync_aggregate");
            altair_stf::process_sync_aggregate(
                state,
                &sync_aggregate,
                &active_balances,
                &pubkey_indices,
                signatures,
            )
        }
        // The fixture's operation file is a whole `BeaconBlockBody`, not a
        // bare payload: checking one needs fields that live on the body
        // alongside it (deneb's and later's blob commitments), not on the
        // payload itself. See this module's own documentation for why every
        // fork from bellatrix on gets its own arm here.
        "execution_payload" => {
            let execution: ExecutionYaml = case.yaml("execution");
            let engine = ExecutionEngine {
                execution_valid: execution.execution_valid,
            };
            match case.fork {
                ForkName::Bellatrix => {
                    let body: bellatrix::BeaconBlockBody = case.ssz("body");
                    bellatrix_stf::process_execution_payload(
                        state,
                        &body.execution_payload,
                        config,
                        &engine,
                    )
                }
                // Capella's specification drops the still-mid-merge-transition
                // check bellatrix's version makes, on the grounds that no
                // chain reaching capella can still be pre-merge.
                ForkName::Capella => {
                    let body: capella::BeaconBlockBody = case.ssz("body");
                    capella_stf::process_execution_payload(
                        state,
                        &body.execution_payload,
                        config,
                        &engine,
                    )
                }
                // Deneb adds the blob commitment count check (EIP-4844),
                // which reads the body's own `blob_kzg_commitments` rather
                // than anything on the payload.
                ForkName::Deneb => {
                    let body: deneb::BeaconBlockBody = case.ssz("body");
                    deneb_stf::process_execution_payload(
                        state,
                        &body.execution_payload,
                        &body.blob_kzg_commitments,
                        config,
                        &engine,
                    )
                }
                // Electra reads a configuration field of its own for that
                // same count (EIP-7691) rather than deneb's fixed one, so it
                // is not deneb's function under a new name; both take the
                // whole body directly instead of a payload and a commitment
                // list separately.
                ForkName::Electra => {
                    let body: electra::BeaconBlockBody = case.ssz("body");
                    electra_stf::process_execution_payload(state, &body, config, &engine)
                }
                // Fulu reads a schedule-aware limit instead of electra's
                // fixed configuration field (EIP-7892), and carries no
                // `BeaconBlockBody` of its own to decode, since fulu changes
                // nothing else about the block or body shape.
                ForkName::Fulu => {
                    let body: electra::BeaconBlockBody = case.ssz("body");
                    fulu_stf::process_execution_payload(state, &body, config, &engine)
                }
                fork @ (ForkName::Phase0 | ForkName::Altair) => {
                    return Err(format!(
                        "execution_payload has no handler for fork `{fork}`"
                    ));
                }
                fork @ (ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 | ForkName::Pq) => {
                    Err(
                        ethlambda_state_transition::beacon::Error::UnsupportedForFork {
                            function: "execution_payload",
                            fork,
                        },
                    )
                }
                ForkName::Lean => lean_is_not_a_fixture_fork("execution_payload"),
            }
        }
        // New in capella, named `address_change` in the fixture tree even
        // though the handler is `bls_to_execution_change`. Reads and writes
        // only fork-invariant fields (the validator registry and the
        // genesis validators root), and no later fork's specification lists
        // a modified version, so capella's own function serves every fork
        // from here on.
        "bls_to_execution_change" => {
            let signed_change: capella::SignedBLSToExecutionChange = case.ssz("address_change");
            capella_stf::process_bls_to_execution_change(state, &signed_change, config, signatures)
        }
        "withdrawals" => match case.fork {
            ForkName::Capella => {
                let payload: capella::ExecutionPayload = case.ssz("execution_payload");
                capella_stf::process_withdrawals(state, &payload)
            }
            // Deneb's own specification lists no modified `process_withdrawals`
            // at all: this is identical to capella's beyond the type of
            // `payload` it takes, since `payload.withdrawals` has to compare
            // against a `deneb::ExecutionPayload`, a different Rust type from
            // `capella::ExecutionPayload` even though both alias the same
            // element type for the list itself.
            ForkName::Deneb => {
                let payload: deneb::ExecutionPayload = case.ssz("execution_payload");
                deneb_stf::process_withdrawals(state, &payload)
            }
            // Electra adds the partial-withdrawal queue sweep (EIP-7251);
            // fulu's specification changes nothing further, and both share
            // deneb's `ExecutionPayload` type for the `payload` parameter,
            // the same reuse `execution_payload`'s electra arm above relies
            // on.
            ForkName::Electra | ForkName::Fulu => {
                let payload: deneb::ExecutionPayload = case.ssz("execution_payload");
                electra_stf::process_withdrawals(state, &payload)
            }
            fork @ (ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix) => {
                return Err(format!("withdrawals has no handler for fork `{fork}`"));
            }
            // Modified again at gloas (EIP-7732): `process_withdrawals` drops
            // its `payload` parameter entirely, since withdrawals are now
            // deterministic from the state alone. This is the one fork whose
            // arm reads no operation file at all.
            // Heze keeps gloas's function, and so do EIP-8483 and PQ.
            ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 | ForkName::Pq => {
                gloas_stf::process_withdrawals(state)
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("withdrawals"),
        },
        // New in gloas (EIP-7732): the block's binding commitment to a
        // builder's payload.
        "execution_payload_bid" => match case.fork {
            ForkName::Pq => {
                let signed_bid: pq::SignedExecutionPayloadBid = case.ssz("execution_payload_bid");
                pq_stf::process_execution_payload_bid(state, &signed_bid, config)
            }
            _ => {
                let signed_bid: gloas::SignedExecutionPayloadBid =
                    case.ssz("execution_payload_bid");
                gloas_stf::process_execution_payload_bid(state, &signed_bid, config, signatures)
            }
        },
        // New in gloas (EIP-7732): the *next* block's processing of the
        // previous slot's payload, so the fixture's operation file is a whole
        // `BeaconBlock`, named `block` like `block_header`'s.
        "parent_execution_payload" => match case.fork {
            ForkName::Gloas => {
                let block: gloas::BeaconBlock = case.ssz("block");
                gloas_stf::process_parent_execution_payload(
                    state,
                    &block,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
            // Heze widens the parent execution requests with the two PQ
            // registration lists (EIP-8483), so its block and function are its
            // own.
            ForkName::Heze => {
                let block: heze::BeaconBlock = case.ssz("block");
                heze_stf::process_parent_execution_payload(
                    state,
                    &block,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
            ForkName::Eip8483 => {
                let block: eip8483::BeaconBlock = case.ssz("block");
                eip8483_stf::process_parent_execution_payload(
                    state,
                    &block,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
            ForkName::Pq => {
                let block: pq::BeaconBlock = case.ssz("block");
                pq_stf::process_parent_execution_payload(
                    state,
                    &block,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
            fork => {
                return Err(format!(
                    "parent_execution_payload has no handler for fork `{fork}`"
                ));
            }
        },
        // `consolidation_request` and `withdrawal_request` are new in
        // electra, alongside `withdrawals`; neither fulu's nor gloas's own
        // specification lists either as modified (gloas's own
        // `apply_parent_execution_payload` is the only caller left once
        // `process_operations` drops the call, but the function itself is
        // unchanged), so electra's own functions serve every later fork's
        // cases too. `ConsolidationRequest` and `WithdrawalRequest` are
        // likewise electra's own containers, reused unchanged, so no fork
        // match is needed for either the type or the call.
        "consolidation_request" => {
            let request: electra::ConsolidationRequest = case.ssz("consolidation_request");
            if case.fork == ForkName::Pq {
                pq_stf::process_consolidation_request(
                    state,
                    &request,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            } else {
                electra_stf::process_consolidation_request(
                    state,
                    &request,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
        }
        // `deposit_request` is new in electra too, but fulu's specification
        // does list a modified version (`beacon-chain.md`'s "Modified
        // `process_deposit_request`"): it drops the statement that sets
        // `deposit_requests_start_index` the first time a request is seen,
        // since fulu retires the eth1-bridge deposit mechanism outright (see
        // `fulu_stf::process_deposit_request`'s own doc). Gloas's own
        // specification does not redefine the function again, so it inherits
        // fulu's version rather than electra's, the same way gloas's own
        // `apply_parent_execution_payload` calls straight into
        // `fulu_stf::process_deposit_request`. Routing a fulu or gloas case to
        // electra's version regardless would still pass every fixture shipped
        // so far, since pyspec's own genesis for both already sets that
        // field, but it is not the function either fork's specification names.
        "deposit_request" => match case.fork {
            ForkName::Fulu | ForkName::Gloas | ForkName::Heze | ForkName::Eip8483 => {
                let request: electra::DepositRequest = case.ssz("deposit_request");
                fulu_stf::process_deposit_request(state, &request)
            }
            ForkName::Pq => {
                let request: electra::DepositRequest = case.ssz("deposit_request");
                pq_stf::process_deposit_request(state, &request)
            }
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra => {
                let request: electra::DepositRequest = case.ssz("deposit_request");
                electra_stf::process_deposit_request(state, &request)
            }
            ForkName::Lean => lean_is_not_a_fixture_fork("deposit_request"),
        },
        "withdrawal_request" => {
            let request: electra::WithdrawalRequest = case.ssz("withdrawal_request");
            if case.fork == ForkName::Pq {
                pq_stf::process_withdrawal_request(
                    state,
                    &request,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            } else {
                electra_stf::process_withdrawal_request(
                    state,
                    &request,
                    config,
                    &active_balances,
                    &pubkey_indices,
                )
            }
        }
        // New in gloas (EIP-8282): the builder registry's own onboarding and
        // exit requests, applied by `apply_parent_execution_payload` the same
        // way the validator registry's own deposit/withdrawal/consolidation
        // requests are.
        "builder_deposit_request" => {
            let request: gloas::BuilderDepositRequest = case.ssz("builder_deposit_request");
            if case.fork == ForkName::Pq {
                pq_stf::process_builder_deposit_request(state, &request, config)
            } else {
                gloas_stf::process_builder_deposit_request(state, &request, config)
            }
        }
        "builder_exit_request" => {
            let request: gloas::BuilderExitRequest = case.ssz("builder_exit_request");
            if case.fork == ForkName::Pq {
                pq_stf::process_builder_exit_request(state, &request, config)
            } else {
                gloas_stf::process_builder_exit_request(state, &request, config)
            }
        }
        // New in heze (EIP-8483), and in the EIP-8483 feature fork: the
        // post-quantum material the PQ fork adopts, in containers and rules of
        // each fork's own.
        "validator_pq_registration_request" => match case.fork {
            ForkName::Heze => {
                let request: heze::ValidatorPqRegistrationRequest =
                    case.ssz("validator_pq_registration_request");
                heze_stf::process_validator_pq_registration_request(
                    state,
                    &request,
                    &pubkey_indices,
                )
            }
            _ => {
                let request: eip8483::ValidatorPqRegistrationRequest =
                    case.ssz("validator_pq_registration_request");
                eip8483_stf::process_validator_pq_registration_request(state, &request)
            }
        },
        "builder_pq_registration_request" => match case.fork {
            ForkName::Heze => {
                let request: heze::BuilderPqRegistrationRequest =
                    case.ssz("builder_pq_registration_request");
                heze_stf::process_builder_pq_registration_request(state, &request)
            }
            _ => {
                let request: eip8483::BuilderPqRegistrationRequest =
                    case.ssz("builder_pq_registration_request");
                eip8483_stf::process_builder_pq_registration_request(state, &request)
            }
        },
        // New in PQ (preregistrations from EIP-8205, exits moved to the
        // execution layer).
        "validator_preregistration_request" => {
            let request: pq::ValidatorPreregistrationRequest =
                case.ssz("validator_preregistration_request");
            pq_stf::process_validator_preregistration_request(state, &request)
        }
        "builder_preregistration_request" => {
            let request: pq::BuilderPreregistrationRequest =
                case.ssz("builder_preregistration_request");
            pq_stf::process_builder_preregistration_request(state, &request)
        }
        "voluntary_exit_request" => {
            let request: pq::VoluntaryExitRequest = case.ssz("voluntary_exit_request");
            pq_stf::process_voluntary_exit_request(state, &request, config, &active_balances)
        }
        "randao" if case.fork == ForkName::Pq => {
            let body: pq::BeaconBlockBody = case.ssz("body");
            pq_stf::process_randao(
                state,
                &body.randao_reveal,
                ethlambda_state_transition::beacon::stf::block::RandaoVerification::Verify,
            )
        }
        // New in gloas (EIP-7732): the payload timeliness committee's vote on
        // whether the *previous* slot's payload showed up on time.
        "payload_attestation" => {
            let payload_attestation: gloas::PayloadAttestation = case.ssz("payload_attestation");
            gloas_stf::process_payload_attestation(state, &payload_attestation, config, signatures)
        }
        other => return Err(format!("unhandled operation `{other}`")),
    };

    Ok(outcome)
}

pub fn trials() -> Vec<Trial> {
    let cases = collect_all_handlers(preset(), "operations");
    let mut trials = vec![super::discovery_trial("operations", cases.len())];

    for (handler, case) in cases {
        trials.push(super::case_trial("operations", case, move |case| {
            let mut state = BeaconState::from_ssz(case.fork, &case.ssz_bytes("pre"))
                .map_err(|err| format!("the fixture's pre-state does not decode: {err:?}"))?;

            let config = super::case_config(case);
            // An electra-or-later attestation picks its aggregate key from the
            // shuffling's committee key sums when they are warm, and a fresh
            // cache is never warm, so the case runs a second time on a copy
            // of the pre-state with the sums built. Both runs must agree.
            let warm_run = (handler == "attestation" && case.fork >= ForkName::Electra)
                .then(|| state.clone());

            let outcome = apply(&handler, case, &mut state, &config, &CommitteeCache::default());
            if let Some(mut warm_state) = warm_run {
                let committees = CommitteeCache::default();
                super::warm_key_sums_around(&committees, &warm_state);
                let warm = apply(&handler, case, &mut warm_state, &config, &committees);
                if warm != outcome {
                    return Err(format!(
                        "the warm-sums run answered {warm:?} where the cold run answered {outcome:?}"
                    ));
                }
                super::check_transition(case, warm, &warm_state)
                    .map_err(|err| format!("warm sums: {err}"))?;
            }
            super::check_transition(case, outcome, &state)
        }));
    }

    trials.push(Trial::test(
        "operations/every_shipped_handler_is_dispatched",
        every_shipped_handler_is_dispatched,
    ));

    trials
}

/// Handlers the fixture release ships that this runner does not dispatch.
///
/// A missing arm in [`apply`] would otherwise be reported per case as a
/// failure, which is correct but noisy. This asserts the set of handlers is
/// the one the runner knows about, so a fixture release that adds an
/// operation fails here, once, with a clear message. The list is flat across
/// forks (it does not say which handler belongs to which fork) because that
/// is exactly what [`apply`]'s per-handler, per-fork match already encodes
/// and enforces at run time; duplicating it here would only give the two a
/// chance to drift apart.
fn every_shipped_handler_is_dispatched() -> Result<(), Failed> {
    let known = [
        "attestation",
        "attester_slashing",
        "block_header",
        "bls_to_execution_change",
        "builder_deposit_request",
        "builder_exit_request",
        "builder_pq_registration_request",
        "consolidation_request",
        "deposit",
        "deposit_request",
        "execution_payload",
        "execution_payload_bid",
        "parent_execution_payload",
        "payload_attestation",
        "proposer_slashing",
        "sync_aggregate",
        "validator_pq_registration_request",
        "voluntary_exit",
        "voluntary_exit_churn",
        "withdrawal_request",
        "withdrawals",
    ];

    let mut unknown: Vec<String> = collect_all_handlers(preset(), "operations")
        .into_iter()
        .filter(|(_, case): &(String, Case)| case.in_scope())
        .map(|(handler, _)| handler)
        .filter(|handler| !known.contains(&handler.as_str()))
        .collect();
    unknown.sort_unstable();
    unknown.dedup();

    if !unknown.is_empty() {
        return Err(Failed::from(format!(
            "the fixture release ships operations this runner does not dispatch: {unknown:?}"
        )));
    }

    Ok(())
}
