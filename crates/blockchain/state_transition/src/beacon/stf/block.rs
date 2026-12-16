//! Block processing: the header, RANDAO, and eth1-vote steps every fork shares,
//! plus the per-fork drivers that run them (and each fork's own operations) in
//! the specification's order.
//!
//! Corresponds to the specification's "Block processing" section (`##
//! Beacon chain state transition function` > `### Block processing`), redefined
//! once per fork here the same way the specification itself redefines
//! `process_block` per fork rather than parameterising a single definition.
//! [`process_block`] is the dispatcher [`super::state_transition`] calls, and
//! [`process_block_phase0`] and [`process_block_altair`] are the two drivers it
//! dispatches to that are actually implemented; see [`super::bellatrix`] and its
//! siblings for the rest, and [`super`]'s module documentation for why none of
//! this needs a shared body type to do it.
//!
//! [`process_block_header`], [`process_randao`], and [`process_eth1_data`] take
//! the fields they read directly rather than a whole body, which is what lets
//! every driver, present and future, call the identical function regardless of
//! what else that fork's body carries.

use crate::beacon::bls::{IndexedPubkey, SignatureSet};
use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{self, BeaconBlockHeader, BeaconState, Eth1Data, altair, phase0};
use crate::beacon::error::{Result, verify};
use crate::beacon::hash::hash;
use crate::beacon::helpers::accessors::{
    get_beacon_proposer_index, get_current_epoch, get_domain, get_randao_mix,
};
use crate::beacon::helpers::math::xor;
use crate::beacon::helpers::misc::compute_signing_root;
use crate::beacon::helpers::target_balances::TargetBalanceDelta;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsSignature, HashTreeRoot as _, Root, Slot, ValidatorIndex};
use crate::beacon::rewards::{NoopRewardCollector, RewardCollector};
use crate::beacon::stf::signatures::SignatureBatch;

use crate::metrics::{StfPhase, timed};

use super::{BlockCaches, ExecutionEngine, bellatrix, capella, deneb, electra, fulu, gloas, heze};

/// Dispatches on the block's fork and runs that fork's own block processing,
/// then verifies every signature the processing deferred.
///
/// Matches [`containers::SignedBeaconBlock`]'s variant once, then hands the
/// unwrapped, fork-specific `BeaconBlock` to the function written for it. Called
/// after [`super::process_slots`] has already advanced the state to the block's
/// slot, so every arm validates and mutates a state already positioned at
/// `signed_block`'s slot.
///
/// Means what it always did, that the block is valid: it builds the
/// [`SignatureBatch`] the drivers push into and checks all of it before
/// returning `Ok`, so a caller needs no knowledge of it.
///
/// An `Err` leaves `state` partly mutated: a check that fails midway leaves
/// the operations before it applied, and a bad signature on an attestation or
/// the sync aggregate, which is found only at the end, leaves that operation
/// applied too (see [`super::signatures`] for which writes may precede their
/// signature's check). Every caller discards the state after an error; block
/// import's `transition_block` returns none with one.
pub fn process_block(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
) -> Result<()> {
    process_block_with_rewards(
        state,
        signed_block,
        config,
        engine,
        caches,
        options,
        &mut NoopRewardCollector,
    )
}

/// [`process_block`], reporting what each operation credits the proposer to
/// `rewards`.
///
/// On an `Err` what `rewards` holds means nothing, like `state`.
#[allow(clippy::too_many_arguments)]
pub fn process_block_with_rewards(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    SignatureBatch::deferred(|signatures| {
        process_block_with_signatures(
            state,
            signed_block,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        )
    })
}

/// [`process_block`]'s dispatch: every signature the block's processing needs
/// is pushed into `signatures`, which [`process_block`] then verifies (what the
/// processing has not already checked on its way).
///
/// An `Err` here, or from the batch after it, leaves `state` partly mutated;
/// see [`process_block`]. A new caller must discard the state after an error.
#[allow(clippy::too_many_arguments)]
fn process_block_with_signatures(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    match signed_block {
        containers::SignedBeaconBlock::Phase0(signed) => process_block_phase0(
            state,
            &signed.message,
            config,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Altair(signed) => process_block_altair(
            state,
            &signed.message,
            config,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Bellatrix(signed) => bellatrix::process_block(
            state,
            &signed.message,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Capella(signed) => capella::process_block(
            state,
            &signed.message,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Deneb(signed) => deneb::process_block(
            state,
            &signed.message,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Electra(signed) => electra::process_block(
            state,
            &signed.message,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        ),
        containers::SignedBeaconBlock::Fulu(signed) => fulu::process_block(
            state,
            &signed.message,
            config,
            engine,
            caches,
            options,
            signatures,
            rewards,
        ),
        // ePBS (EIP-7732) restructures block processing around a builder's
        // bid rather than an embedded payload: a gloas block carries no
        // payload for `engine` to answer for, so this arm never reaches it.
        containers::SignedBeaconBlock::Gloas(signed) => gloas::process_block(
            state,
            &signed.message,
            config,
            caches,
            options,
            signatures,
            rewards,
        ),
        // Heze's own driver: gloas's without the eth1 vote (EIP-8015), and
        // with the post-quantum registration requests in the parent payload
        // (EIP-8483).
        containers::SignedBeaconBlock::Heze(signed) => heze::process_block(
            state,
            &signed.message,
            config,
            caches,
            options,
            signatures,
            rewards,
        ),
        // PQ's driver (EIP-8530, EIP-8558): every signature is leanXMSS and
        // verified on its own, so nothing enters `signatures`. It collects no
        // rewards: the rewards endpoints refuse a PQ block.
        containers::SignedBeaconBlock::Pq(signed) => {
            super::pq::process_block(state, &signed.message, config, caches, options)
        }
        containers::SignedBeaconBlock::Lean(_) => {
            crate::beacon::lean_block_unreachable("process_block")
        }
    }
}

/// Phase0's block processing: the header, the RANDAO reveal, the eth1 vote,
/// then every operation, in the specification's order.
pub fn process_block_phase0(
    state: &mut BeaconState,
    block: &phase0::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    // The body's root is an argument, so it is hashed inside the timed span:
    // it is part of what a header costs.
    timed(StfPhase::BlockHeader, || {
        process_block_header(
            state,
            block.slot,
            block.proposer_index,
            block.parent_root,
            block.body.hash_tree_root(),
        )
    })?;
    process_randao(state, &block.body.randao_reveal, options.randao, signatures)?;
    process_eth1_data(state, &block.body.eth1_data)?;
    crate::beacon::stf::operations::process_operations(
        state,
        &block.body.proposer_slashings,
        &block.body.attester_slashings,
        &block.body.attestations,
        &block.body.deposits,
        &block.body.voluntary_exits,
        config,
        caches.committees,
        caches.active_balances,
        options.target_delta,
        signatures,
        rewards,
    )?;
    Ok(())
}

/// Altair's block processing: phase0's steps, plus the sync aggregate.
///
/// The sync aggregate runs last, after every operation, matching the
/// specification's own `process_block`, which appends
/// `process_sync_aggregate(state, block.body.sync_aggregate)` to phase0's list
/// rather than interleaving it earlier.
pub fn process_block_altair(
    state: &mut BeaconState,
    block: &altair::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    // The body's root is an argument, so it is hashed inside the timed span:
    // it is part of what a header costs.
    timed(StfPhase::BlockHeader, || {
        process_block_header(
            state,
            block.slot,
            block.proposer_index,
            block.parent_root,
            block.body.hash_tree_root(),
        )
    })?;
    process_randao(state, &block.body.randao_reveal, options.randao, signatures)?;
    process_eth1_data(state, &block.body.eth1_data)?;
    crate::beacon::stf::operations::process_operations(
        state,
        &block.body.proposer_slashings,
        &block.body.attester_slashings,
        &block.body.attestations,
        &block.body.deposits,
        &block.body.voluntary_exits,
        config,
        caches.committees,
        caches.active_balances,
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

// spec-ref: phase0/beacon-chain.md#process_block_header
/// Validates a block's header against the state and records it as the state's
/// `latest_block_header`.
///
/// Checks, in order: the slot matches the state's current slot, the slot is
/// strictly after the previous header's, the proposer index is the one the
/// shuffling computes for this slot, the parent root matches the previous
/// header's own root, and the proposer has not been slashed. The slashed check
/// runs last because the specification itself runs it after the header has
/// already been overwritten, which is one more reason an invalid block cannot
/// be retried against the same state: by the time this returns an error, the
/// header it rejected the block for is already gone.
///
/// Takes `body_root` rather than a body to hash itself, unlike every other
/// piece a driver hands this module's shared steps: a body's shape is
/// fork-specific, so only the caller, which already knows which fork it is
/// calling from, can compute `hash_tree_root()` on it. This function makes no
/// assertion about `body_root` beyond using it verbatim as the header's own
/// field; the caller must pass `block.body.hash_tree_root()`, and a wrong value
/// here would corrupt the header exactly as a wrong value from the
/// specification's own `hash_tree_root(block.body)` would.
pub fn process_block_header(
    state: &mut BeaconState,
    slot: Slot,
    proposer_index: ValidatorIndex,
    parent_root: Root,
    body_root: Root,
) -> Result<()> {
    verify(slot == state.slot(), "block.slot == state.slot")?;
    verify(
        slot > state.latest_block_header().slot,
        "block.slot > state.latest_block_header.slot",
    )?;
    verify(
        proposer_index == get_beacon_proposer_index(state)?,
        "block.proposer_index == get_beacon_proposer_index(state)",
    )?;
    verify(
        parent_root == state.latest_block_header().hash_tree_root(),
        "block.parent_root == hash_tree_root(state.latest_block_header)",
    )?;

    *state.latest_block_header_mut() = BeaconBlockHeader {
        slot,
        proposer_index,
        parent_root,
        // Left zero for the reason given on `super::process_slot`'s doc
        // comment: a block cannot commit to the root of the state it produces.
        state_root: Root::ZERO,
        body_root,
    };

    verify(
        !state.validator(proposer_index)?.slashed,
        "proposer is not slashed",
    )?;
    Ok(())
}

/// What `process_block` may leave unchecked, and what it collects on the side.
/// The default checks everything the specification does and collects nothing.
/// Block import checks everything too, and sets only `target_delta`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockProcessingOptions<'a> {
    pub randao: RandaoVerification,
    /// Collects what the block's attestations add to the unslashed
    /// TIMELY_TARGET balances, for fork choice's incremental pulled-up tip
    /// (see [`crate::beacon::helpers::target_balances`]). `None` for every
    /// caller that does not keep those totals. Carried here rather than as a
    /// parameter of its own because this is the one per-call value every fork's
    /// driver already receives.
    pub target_delta: Option<&'a TargetBalanceDelta>,
    /// Observes a PQ block's ordinary attestation signature phase, for the
    /// one import that measures it. `None` for every other caller; it never
    /// changes what the block's processing decides.
    pub attestation_signatures:
        Option<&'a crate::beacon::observation::AttestationSignatureObserver>,
}

/// Whether `process_randao` verifies the proposer's reveal before mixing it in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RandaoVerification {
    #[default]
    Verify,
    /// Block production for a caller that set `skip_randao_verification`: the
    /// reveal is the point at infinity, which verifies against no key, so the
    /// state root can only be computed by mixing it in unchecked.
    Skip,
}

/// Verifies the proposer's RANDAO reveal (unless `verification` skips it), then
/// mixes the reveal into the current epoch's randao mix.
///
/// In the specification's order: the reveal is checked before the mix takes
/// it, so nothing that reads the mix ever sees an unverified reveal. The check
/// goes through `signatures` with everything already pending (in gloas, the
/// builder's bid processed just before this), one batch for both.
///
/// The reveal signs the epoch rather than the slot, so the same signature would
/// verify for every slot of the epoch: the mix it feeds is per-epoch, not
/// per-slot, and a skipped slot leaves nothing for the next proposer to reveal
/// differently.
pub fn process_randao(
    state: &mut BeaconState,
    randao_reveal: &BlsSignature,
    verification: RandaoVerification,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    timed(StfPhase::Randao, || {
        apply_randao(state, randao_reveal, verification, signatures)
    })
}

fn apply_randao(
    state: &mut BeaconState,
    randao_reveal: &BlsSignature,
    verification: RandaoVerification,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    let proposer_index = get_beacon_proposer_index(state)?;
    let domain = get_domain(state, constants::DOMAIN_RANDAO, None);
    let signing_root = compute_signing_root(epoch.hash_tree_root(), domain);

    let proposer = state.validator(proposer_index)?;
    if verification == RandaoVerification::Verify {
        signatures.push(
            SignatureSet::single(
                &IndexedPubkey {
                    index: proposer_index,
                    pubkey: proposer.pubkey,
                },
                signing_root,
                randao_reveal,
            ),
            "RANDAO reveal signature",
        )?;
        signatures.verify_pending()?;
    }

    let mix = xor(get_randao_mix(state, epoch), hash(&randao_reveal.0));
    let position = epoch as usize % preset::epochs_per_historical_vector();
    state.randao_mixes_mut()[position] = mix;
    Ok(())
}

/// Records the block's eth1 vote, adopting it once it holds a majority within
/// the voting period.
///
/// The voting period is `EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH`, the
/// specification's own expression for it. Both are preset values rather than
/// per-chain configuration, which is why this function needs no `Config`. The
/// count used for the majority check includes the vote just appended, so a
/// single block can supply the deciding vote.
pub fn process_eth1_data(state: &mut BeaconState, eth1_data: &Eth1Data) -> Result<()> {
    timed(StfPhase::Eth1Data, || apply_eth1_data(state, eth1_data))
}

fn apply_eth1_data(state: &mut BeaconState, eth1_data: &Eth1Data) -> Result<()> {
    state.eth1_data_votes_mut()?.push(eth1_data.clone())?;

    let matching_votes = state
        .eth1_data_votes()?
        .iter()
        .filter(|vote| *vote == eth1_data)
        .count() as u64;
    let voting_period_slots = preset::epochs_per_eth1_voting_period() * preset::slots_per_epoch();
    if matching_votes * 2 > voting_period_slots {
        *state.eth1_data_mut()? = eth1_data.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::bls;
    use crate::beacon::primitives::Bytes32;
    use crate::beacon::stf::signatures::checked;

    /// An otherwise-empty block body, since the header, RANDAO, and eth1 checks
    /// below never look past its `hash_tree_root`.
    fn empty_body() -> phase0::BeaconBlockBody {
        phase0::BeaconBlockBody {
            randao_reveal: BlsSignature::default(),
            eth1_data: Eth1Data::default(),
            graffiti: Bytes32::ZERO,
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: Default::default(),
            deposits: Default::default(),
            voluntary_exits: Default::default(),
        }
    }

    #[test]
    fn a_mismatched_parent_root_is_rejected() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let proposer_index = get_beacon_proposer_index(&state).unwrap();

        let block = phase0::BeaconBlock {
            slot: state.slot(),
            proposer_index,
            // Deliberately wrong: the real parent root is
            // `state.latest_block_header().hash_tree_root()`.
            parent_root: Root::repeat_byte(0xab),
            state_root: Root::ZERO,
            body: empty_body(),
        };

        assert!(
            process_block_header(
                &mut state,
                block.slot,
                block.proposer_index,
                block.parent_root,
                block.body.hash_tree_root(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_slashed_proposer_is_rejected() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let proposer_index = get_beacon_proposer_index(&state).unwrap();
        state.validator_mut(proposer_index).unwrap().slashed = true;

        let block = phase0::BeaconBlock {
            slot: state.slot(),
            proposer_index,
            parent_root: state.latest_block_header().hash_tree_root(),
            state_root: Root::ZERO,
            body: empty_body(),
        };

        assert!(
            process_block_header(
                &mut state,
                block.slot,
                block.proposer_index,
                block.parent_root,
                block.body.hash_tree_root(),
            )
            .is_err()
        );
    }

    #[test]
    fn skipping_randao_verification_mixes_in_the_infinity_reveal() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let epoch = get_current_epoch(&state);
        let reveal = BlsSignature(bls::G2_POINT_AT_INFINITY);
        let expected = xor(get_randao_mix(&state, epoch), hash(&reveal.0));

        checked(|s| process_randao(&mut state, &reveal, RandaoVerification::Skip, s)).unwrap();

        assert_eq!(get_randao_mix(&state, epoch), expected);
    }

    /// A reveal signed by the right proposer over the wrong message.
    fn reveal_over(state: &BeaconState, signed: Root) -> BlsSignature {
        let proposer = get_beacon_proposer_index(state).unwrap();
        crate::beacon::helpers::test_state::sign_for(proposer as usize, signed)
    }

    /// The reveal the proposer of `state`'s slot really makes.
    fn valid_reveal(state: &BeaconState) -> BlsSignature {
        let epoch = get_current_epoch(state);
        let domain = get_domain(state, constants::DOMAIN_RANDAO, None);
        reveal_over(state, compute_signing_root(epoch.hash_tree_root(), domain))
    }

    /// The spec's order: the reveal is verified, and only then mixed in. A bad
    /// one is refused by `process_randao` itself, with the mix untouched, even
    /// though the batch it goes through defers.
    #[test]
    fn a_bad_randao_reveal_is_rejected_before_it_is_mixed_in() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let epoch = get_current_epoch(&state);
        let mix_before = get_randao_mix(&state, epoch);
        let reveal = reveal_over(&state, Root::repeat_byte(7));
        let mut signatures = SignatureBatch::new();

        let err = process_randao(
            &mut state,
            &reveal,
            RandaoVerification::Verify,
            &mut signatures,
        )
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("RANDAO reveal signature"),
            "{err:?}"
        );
        assert_eq!(get_randao_mix(&state, epoch), mix_before);
    }

    /// What gloas's bid is to the reveal: a set pushed before it is checked
    /// with it, before the mix, and a bad one rejects under its own label.
    #[test]
    fn a_bad_set_pending_before_the_reveal_is_rejected_with_it() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let epoch = get_current_epoch(&state);
        let mix_before = get_randao_mix(&state, epoch);
        let reveal = valid_reveal(&state);
        let forged = SignatureSet::single(
            &state.validator(0).unwrap().pubkey,
            Root::repeat_byte(1),
            &crate::beacon::helpers::test_state::sign_for(0, Root::repeat_byte(2)),
        );
        let mut signatures = SignatureBatch::new();
        signatures
            .push(forged, "the set before the reveal")
            .unwrap();

        let err = process_randao(
            &mut state,
            &reveal,
            RandaoVerification::Verify,
            &mut signatures,
        )
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("the set before the reveal"),
            "{err:?}"
        );
        assert_eq!(get_randao_mix(&state, epoch), mix_before);
    }

    #[test]
    fn a_valid_randao_reveal_is_verified_and_mixed_in() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let epoch = get_current_epoch(&state);
        let reveal = valid_reveal(&state);
        let expected = xor(get_randao_mix(&state, epoch), hash(&reveal.0));
        let mut signatures = SignatureBatch::new();

        process_randao(
            &mut state,
            &reveal,
            RandaoVerification::Verify,
            &mut signatures,
        )
        .unwrap();
        assert!(
            signatures.is_empty(),
            "the reveal was checked, not deferred"
        );
        assert_eq!(get_randao_mix(&state, epoch), expected);
    }

    #[test]
    fn skipping_randao_verification_pushes_nothing() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let reveal = BlsSignature(bls::G2_POINT_AT_INFINITY);
        let mut signatures = SignatureBatch::new();

        process_randao(
            &mut state,
            &reveal,
            RandaoVerification::Skip,
            &mut signatures,
        )
        .unwrap();
        assert!(signatures.is_empty());
    }

    #[test]
    fn verifying_randao_rejects_the_infinity_reveal() {
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        let reveal = BlsSignature(bls::G2_POINT_AT_INFINITY);

        assert!(
            checked(|s| process_randao(&mut state, &reveal, RandaoVerification::Verify, s))
                .is_err()
        );
    }
}
