//! PQ's gossip rules over a hand-built PQ chain ([`pq_test_chain`]): every
//! message is signed with a real leanXMSS key, and every refusal is of a
//! message that differs from an accepted one in the one thing its rule reads.

use std::num::NonZeroUsize;
use std::sync::Arc;

use ethlambda_storage::CacheKey;
use ethlambda_types::beacon::operation::BeaconOperation;

use super::operations::{self, SeenOperations};
use super::test_support::builder_scene::record_verified_payload;
use super::test_support::{seen_attestations, seen_blocks, seen_envelopes, slot_start_ms};
use super::{
    IgnoreReason, Outcome, QueueReason, RejectReason, SeenPayloadAttestations, block, envelope,
    execution_payload_bid, payload_attestation, pq_attestation, proposer_preferences,
};
use crate::beacon::builder_market::BuilderMarket;
use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{
    AttestationData, BeaconState, PayloadAttestationMessage, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences, gloas,
    heze, pq,
};
use crate::beacon::fork::ForkName;
use crate::beacon::fork_choice::{self, PayloadStatus, Store};
use crate::beacon::helpers::accessors::{get_current_epoch, get_domain, get_randao_mix};
use crate::beacon::helpers::gloas::get_ptc;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::pq_test_chain::{self as chain, Contents, Link, Parent, Signers};
use crate::beacon::precheck::{PrecheckError, Reference, fixed_proposer, precheck_block};
use crate::beacon::primitives::{
    ExecutionAddress, ExecutionBlockHash, HashTreeRoot as _, Root, Slot, ValidatorIndex,
    XmssSignature,
};
use crate::beacon::{heze_test_chain, preset};

/// The signer index of the scene's builder: one past the validators.
fn builder_signer() -> ValidatorIndex {
    validators() as ValidatorIndex
}

/// More validators than the attesting set seats, so some active validator
/// attests nowhere.
fn validators() -> usize {
    4 * preset::slots_per_epoch() as usize
}

fn config() -> Config {
    chain::config(2 * preset::slots_per_epoch(), preset::slots_per_epoch())
}

struct Scene {
    config: Config,
    signers: Signers,
    store: Store,
    /// The chain the store imported, its anchor first.
    links: Vec<Link>,
}

/// A chain of three blocks on a PQ genesis, the last of them the head.
fn scene() -> Scene {
    let config = config();
    let signers = Signers::new(validators() + 1, 32, 3 * preset::slots_per_epoch());
    let anchor = chain::genesis_of(&signers, validators(), &config, &[]);
    let mut store = chain::store(&anchor, &config);
    let mut links = vec![anchor];
    for slot in 1..=3 {
        let parent = links.last().expect("the anchor");
        let link = chain::build_block(&parent.post, slot, &signers, &Contents::default(), &config);
        chain::import(&mut store, &link, &config);
        links.push(link);
    }
    Scene {
        config,
        signers,
        store,
        links,
    }
}

impl Scene {
    fn head(&self) -> &Link {
        self.links.last().expect("the head")
    }

    fn state(&self) -> &BeaconState {
        &self.head().post
    }

    /// 100 ms into `slot`.
    fn at(&self, slot: Slot) -> u64 {
        slot_start_ms(&self.store, slot) + 100
    }

    /// A vote for the head cast in the head's own slot.
    fn data(&self) -> AttestationData {
        chain::attestation_data(self.state(), self.state().slot(), self.head().root)
    }

    /// The votes for the head in its own slot, by the members `attests`
    /// keeps.
    fn votes(&self, attests: impl Fn(ValidatorIndex) -> bool) -> Vec<pq::SingleAttestation> {
        chain::single_attestations(self.state(), self.data(), &self.signers, attests)
    }

    fn judge_vote(&self, vote: &pq::SingleAttestation) -> Outcome {
        pq_attestation::validate(
            &seen_attestations(),
            &self.store,
            vote,
            0,
            self.at(vote.data.slot),
        )
    }

    fn judge(&self, operation: &BeaconOperation) -> Outcome {
        operations::validate(
            &SeenOperations::default(),
            &self.store,
            operation,
            self.at(self.state().slot()),
        )
    }
}

// ---------------------------------------------------------------------------
// `beacon_block`
// ---------------------------------------------------------------------------

fn pq_block(link: &Link) -> pq::SignedBeaconBlock {
    let SignedBeaconBlock::Pq(block) = &link.block else {
        panic!("a PQ chain")
    };
    (**block).clone()
}

#[test]
fn a_signed_block_is_accepted_and_a_forged_one_rejected() {
    let scene = scene();
    let slot = scene.state().slot() + 1;
    let next = chain::build_block(
        scene.state(),
        slot,
        &scene.signers,
        &Contents::default(),
        &scene.config,
    );
    let judge = |block: SignedBeaconBlock| {
        block::validate(&seen_blocks(), &scene.store, &block, scene.at(slot))
    };
    assert_eq!(judge(next.block.clone()), Outcome::Accept);

    // The same message under another validator's signature, and an altered
    // message under the proposer's.
    let proposer = next.block.proposer_index();
    let domain = get_domain(scene.state(), constants::DOMAIN_BEACON_PROPOSER, None);
    let mut forged = pq_block(&next);
    let other = (proposer + 1) % validators() as u64;
    forged.signature = scene.signers.sign(other, next.root, domain);
    let bad_signature = Outcome::Reject(RejectReason::BadSignature);
    assert_eq!(
        judge(SignedBeaconBlock::Pq(Box::new(forged))),
        bad_signature
    );
    let mut altered = pq_block(&next);
    altered.message.state_root = Root::repeat_byte(1);
    assert_eq!(
        judge(SignedBeaconBlock::Pq(Box::new(altered))),
        bad_signature
    );

    // A block by a validator that is not the slot's proposer, signed by it.
    let mut usurped = pq_block(&next);
    usurped.message.proposer_index = other;
    usurped.signature = scene
        .signers
        .sign(other, usurped.message.hash_tree_root(), domain);
    assert_eq!(
        judge(SignedBeaconBlock::Pq(Box::new(usurped))),
        Outcome::Reject(RejectReason::WrongProposer)
    );
}

/// No SSZ type bounds the signatures of a body, so the topic counts them, by
/// the attesters named, before it looks for the parent.
#[test]
fn a_block_with_too_many_signatures_is_rejected() {
    let scene = scene();
    let slot = scene.state().slot() + 1;
    let next = chain::build_block(
        scene.state(),
        slot,
        &scene.signers,
        &Contents::default(),
        &scene.config,
    );
    let with_signatures = |count: u64| {
        let per_attestation = count.div_ceil(preset::MAX_ATTESTATIONS_IZAR as u64);
        let mut left = count;
        let mut block = pq_block(&next);
        let mut attestations = Vec::new();
        while left > 0 {
            let here = left.min(per_attestation);
            left -= here;
            let mut aggregation_bits =
                gloas::AggregationBits::with_length(here as usize).expect("within the limit");
            for position in 0..here as usize {
                aggregation_bits.set(position, true).expect("in range");
            }
            attestations.push(pq::Attestation {
                aggregation_bits,
                data: scene.data(),
                signature: Default::default(),
                committee_bits: Default::default(),
            });
        }
        block.message.body.attestations = attestations.try_into().expect("at most 16");
        // An unknown parent: past the count, the block is queued or dropped
        // for that instead.
        block.message.parent_root = Root::repeat_byte(0xee);
        block::validate(
            &seen_blocks(),
            &scene.store,
            &SignedBeaconBlock::Pq(Box::new(block)),
            scene.at(slot),
        )
    };
    let limit = preset::max_attestation_signatures_per_block();
    let too_many = Outcome::Reject(RejectReason::TooManySignatures);
    assert_eq!(with_signatures(limit + 1), too_many);
    assert_ne!(with_signatures(limit), too_many);
}

/// Each attestation carries one signature for each set aggregation bit, and
/// each half of an attester slashing one for each index (consensus-specs
/// #6076): one short or one extra is rejected, whatever the parent.
#[test]
fn a_block_whose_signatures_do_not_match_its_attesters_is_rejected() {
    let scene = scene();
    let slot = scene.state().slot() + 1;
    let next = chain::build_block(
        scene.state(),
        slot,
        &scene.signers,
        &Contents::default(),
        &scene.config,
    );
    let judge = |attestation: usize, halves: [usize; 2]| {
        let signatures = |count: usize| -> pq::XmssSignatures {
            vec![XmssSignature::default(); count].try_into().unwrap()
        };
        let mut aggregation_bits = gloas::AggregationBits::with_length(3).unwrap();
        for bit in [0, 2] {
            aggregation_bits.set(bit, true).unwrap();
        }
        let half = |count| pq::IndexedAttestation {
            attesting_indices: vec![1, 2].try_into().unwrap(),
            data: scene.data(),
            signature: signatures(count),
        };
        let mut block = pq_block(&next);
        block.message.parent_root = Root::repeat_byte(0xee);
        block.message.body.attestations = vec![pq::Attestation {
            aggregation_bits,
            data: scene.data(),
            signature: signatures(attestation),
            committee_bits: Default::default(),
        }]
        .try_into()
        .unwrap();
        block.message.body.attester_slashings = vec![pq::AttesterSlashing {
            attestation_1: half(halves[0]),
            attestation_2: half(halves[1]),
        }]
        .try_into()
        .unwrap();
        block::validate(
            &seen_blocks(),
            &scene.store,
            &SignedBeaconBlock::Pq(Box::new(block)),
            scene.at(slot),
        )
    };
    let wrong = Outcome::Reject(RejectReason::WrongSignatureCount);
    assert_ne!(judge(2, [2, 2]), wrong);
    for (attestation, halves) in [
        (1, [2, 2]),
        (3, [2, 2]),
        (2, [1, 2]),
        (2, [3, 2]),
        (2, [2, 1]),
        (2, [2, 3]),
    ] {
        assert_eq!(
            judge(attestation, halves),
            wrong,
            "{attestation} {halves:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The upgrade boundary
// ---------------------------------------------------------------------------

/// A store whose head is the last block before the upgrade, its clock at the
/// first slot of the upgrade epoch.
fn crossing() -> (Link, Config, Signers, Store) {
    let count = heze_test_chain::VALIDATORS;
    let spe = preset::slots_per_epoch();
    // More than an anchor epoch's slots: the crossing is at epoch 1 or 2.
    let signers = Signers::new(count, 16, 6 * spe);
    let (anchor, config) = chain::heze_anchor(&signers, spe, spe / 2);
    let mut store = chain::store(&anchor, &config);
    let first_slot = compute_start_slot_at_epoch(config.fork_epoch(ForkName::Pq));
    chain::tick_to(&mut store, first_slot, &config);
    (anchor, config, signers, store)
}

/// The first PQ block builds on a heze post-state, which holds no XMSS key
/// and whose proposer lookahead names the upgrade epoch's proposers as they
/// were before the upgrade drew them again. It is judged against that state
/// advanced across the upgrade, by gossip and by the check blocks pass before
/// they are held.
#[test]
fn the_first_pq_block_on_a_heze_parent_is_accepted() {
    let (anchor, config, signers, store) = crossing();
    let slot = fork_choice::get_current_slot(&store, &config);
    assert_eq!(anchor.post.fork_name(), ForkName::Heze);
    let first = chain::build_block(&anchor.post, slot, &signers, &Contents::default(), &config);
    assert_eq!(first.post.fork_name(), ForkName::Pq);

    let now = slot_start_ms(&store, slot) + 100;
    assert_eq!(
        block::validate(&seen_blocks(), &store, &first.block, now),
        Outcome::Accept
    );
    let judging =
        fork_choice::judging_state(&store, anchor.root, &config).expect("an advanced state");
    assert_eq!(judging.fork_name(), ForkName::Pq);
    assert_eq!(
        precheck_block(
            &first.block,
            first.root,
            Reference::Parent(&judging),
            &config
        ),
        Ok(())
    );
    // The heze state fixes no proposer past the upgrade, whatever its
    // lookahead holds there, and cannot judge the block.
    assert_eq!(fixed_proposer(&anchor.post, slot, &config), None);
    assert!(fixed_proposer(&anchor.post, slot - 1, &config).is_some());
    assert_eq!(
        precheck_block(
            &first.block,
            first.root,
            Reference::Parent(&anchor.post),
            &config
        ),
        Err(PrecheckError::UnknownProposer {
            proposer: first.block.proposer_index()
        })
    );

    // The proposer the stale lookahead names is refused when it differs.
    let stale = {
        let BeaconState::Heze(inner) = &anchor.post else {
            unreachable!("built as heze")
        };
        let window = compute_start_slot_at_epoch(compute_epoch_at_slot(anchor.post.slot()));
        inner.proposer_lookahead[(slot - window) as usize]
    };
    if stale != first.block.proposer_index() {
        let mut block = pq_block(&first);
        block.message.proposer_index = stale;
        let domain = get_domain(&first.post, constants::DOMAIN_BEACON_PROPOSER, None);
        block.signature = signers.sign(stale, block.message.hash_tree_root(), domain);
        assert_eq!(
            block::validate(
                &seen_blocks(),
                &store,
                &SignedBeaconBlock::Pq(Box::new(block)),
                now
            ),
            Outcome::Reject(RejectReason::WrongProposer)
        );
    }
}

/// A block whose parent is unknown is queued on its signature alone, checked
/// against the head: at the boundary, the head advanced across the upgrade.
#[test]
fn an_orphan_at_the_boundary_is_queued_on_its_signature() {
    let (anchor, config, signers, store) = crossing();
    let slot = fork_choice::get_current_slot(&store, &config);
    let first = chain::build_block(&anchor.post, slot, &signers, &Contents::default(), &config);
    let domain = get_domain(&first.post, constants::DOMAIN_BEACON_PROPOSER, None);
    let mut orphan = pq_block(&first);
    orphan.message.parent_root = Root::repeat_byte(0xee);
    let proposer = orphan.message.proposer_index;
    let root = orphan.message.hash_tree_root();
    let judge = |signature: XmssSignature| {
        let mut block = orphan.clone();
        block.signature = signature;
        block::validate(
            &seen_blocks(),
            &store,
            &SignedBeaconBlock::Pq(Box::new(block)),
            slot_start_ms(&store, slot) + 100,
        )
    };
    assert_eq!(
        judge(signers.sign(proposer, root, domain)),
        Outcome::Queue(QueueReason::ParentUnknown)
    );
    let other = (proposer + 1) % signers.len() as u64;
    assert_eq!(
        judge(signers.sign(other, root, domain)),
        Outcome::Reject(RejectReason::BadSignature)
    );
}

/// `get_head_state` while the head is from before the upgrade: its state
/// advanced to the fork, once, and before the clock gets there the head's own.
#[test]
fn the_head_state_is_advanced_across_the_upgrade_once_the_clock_reaches_it() {
    let (anchor, config, _, store) = crossing();
    let state = fork_choice::get_head_state(&store, &config).expect("a head state");
    let fork_epoch = config.fork_epoch(ForkName::Pq);
    assert_eq!(state.fork_name(), ForkName::Pq);
    assert_eq!(state.slot(), compute_start_slot_at_epoch(fork_epoch));
    let again = fork_choice::get_head_state(&store, &config).expect("a head state");
    assert!(Arc::ptr_eq(&state, &again), "the advanced state is cached");

    let early = chain::store(&anchor, &config);
    let state = fork_choice::get_head_state(&early, &config).expect("a head state");
    assert_eq!(state.fork_name(), ForkName::Heze);
}

// ---------------------------------------------------------------------------
// `beacon_attestation_0`
// ---------------------------------------------------------------------------

#[test]
fn core_and_orbit_votes_are_accepted() {
    let scene = scene();
    let epoch = get_current_epoch(scene.state());
    // A slot seats a few attesters only, so both kinds come from the votes of
    // every slot of the chain, each for that slot's own block.
    let votes = |attests: &dyn Fn(ValidatorIndex) -> bool| -> Vec<pq::SingleAttestation> {
        scene.links[1..]
            .iter()
            .flat_map(|link| {
                let data = chain::attestation_data(&link.post, link.post.slot(), link.root);
                chain::single_attestations(&link.post, data, &scene.signers, attests)
            })
            .collect()
    };
    let core = votes(&|index| chain::in_core(scene.state(), epoch, index));
    let orbit = votes(&|index| chain::in_orbit(scene.state(), epoch, index));
    assert!(!core.is_empty() && !orbit.is_empty());
    for vote in core.iter().chain(&orbit) {
        assert_eq!(scene.judge_vote(vote), Outcome::Accept, "{vote:?}");
    }

    // The second vote of one attester for one target epoch is ignored.
    let mut seen = seen_attestations();
    let vote = &core[0];
    assert!(seen.record_vote(epoch, vote.attester_index));
    assert_eq!(
        pq_attestation::validate(&seen, &scene.store, vote, 0, scene.at(vote.data.slot)),
        Outcome::Ignore(IgnoreReason::AlreadySeen)
    );
}

#[test]
fn a_vote_from_outside_the_attesting_set_is_rejected() {
    let scene = scene();
    let epoch = get_current_epoch(scene.state());
    let outsider = (0..validators() as ValidatorIndex)
        .find(|&index| {
            !chain::in_core(scene.state(), epoch, index)
                && !chain::in_orbit(scene.state(), epoch, index)
        })
        .expect("the registry is larger than the attesting set");
    // Active, and validly signed: only its seat is missing.
    let vote = chain::sign_single(scene.state(), scene.data(), 0, outsider, &scene.signers);
    assert_eq!(
        scene.judge_vote(&vote),
        Outcome::Reject(RejectReason::NotInCommittee)
    );
}

#[test]
fn a_vote_with_a_bad_xmss_signature_is_rejected() {
    let scene = scene();
    let votes = scene.votes(|_| true);
    let bad_signature = Outcome::Reject(RejectReason::BadSignature);

    let mut flipped = votes[0].clone();
    flipped.signature.0[100] ^= 1;
    assert_eq!(scene.judge_vote(&flipped), bad_signature);
    // Another attester's signature over the very same data.
    let mut swapped = votes[0].clone();
    swapped.signature = votes[1].signature.clone();
    assert_eq!(scene.judge_vote(&swapped), bad_signature);
    let mut empty = votes[0].clone();
    empty.signature = XmssSignature::default();
    assert_eq!(scene.judge_vote(&empty), bad_signature);
}

#[test]
fn a_votes_index_subnet_and_epoch_rules() {
    let scene = scene();
    let vote = scene.votes(|_| true).remove(0);
    let now = scene.at(vote.data.slot);
    let judge = |vote: &pq::SingleAttestation, subnet, now| {
        pq_attestation::validate(&seen_attestations(), &scene.store, vote, subnet, now)
    };

    let mut edited = vote.clone();
    edited.data.index = 2;
    assert_eq!(
        judge(&edited, 0, now),
        Outcome::Reject(RejectReason::DataIndexOutOfRange)
    );
    let mut edited = vote.clone();
    edited.committee_index = 63;
    assert_eq!(
        judge(&edited, 0, now),
        Outcome::Reject(RejectReason::CommitteeIndex)
    );
    // Every vote belongs to subnet 0.
    assert_eq!(
        judge(&vote, 1, now),
        Outcome::Reject(RejectReason::WrongSubnet)
    );
    let mut edited = vote.clone();
    edited.data.target.epoch += 1;
    assert_eq!(
        judge(&edited, 0, now),
        Outcome::Reject(RejectReason::EpochMismatch)
    );
    assert_eq!(
        judge(&vote, 0, scene.at(vote.data.slot - 2)),
        Outcome::Ignore(IgnoreReason::FutureSlot)
    );
    let two_epochs_on = vote.data.slot + 2 * preset::slots_per_epoch();
    assert_eq!(
        judge(&vote, 0, scene.at(two_epochs_on)),
        Outcome::Ignore(IgnoreReason::OutsideEpochWindow)
    );
    let mut edited = vote;
    edited.data.beacon_block_root = Root::repeat_byte(0xee);
    assert_eq!(
        judge(&edited, 0, now),
        Outcome::Ignore(IgnoreReason::UnknownBlock)
    );
}

/// The first votes of the upgrade epoch come while the head is still a heze
/// block: their committees are that block's state's, advanced. A vote whose target
/// is from before the upgrade is ignored, since no block may include it.
#[test]
fn votes_across_the_upgrade_read_the_voted_blocks_advanced_state() {
    let (anchor, config, signers, store) = crossing();
    let slot = fork_choice::get_current_slot(&store, &config);
    let epoch = compute_epoch_at_slot(slot);
    let state = fork_choice::get_head_state(&store, &config).expect("a head state");
    let data = AttestationData {
        slot,
        index: 0,
        beacon_block_root: anchor.root,
        source: state.current_justified_checkpoint(),
        target: crate::beacon::containers::Checkpoint {
            epoch,
            root: anchor.root,
        },
    };
    let votes = chain::single_attestations(&state, data, &signers, |_| true);
    assert!(!votes.is_empty());
    let now = slot_start_ms(&store, slot) + 100;
    for vote in &votes {
        assert_eq!(
            pq_attestation::validate(&seen_attestations(), &store, vote, 0, now),
            Outcome::Accept
        );
    }

    let mut early = votes[0].clone();
    early.data.slot = slot - 1;
    early.data.target.epoch = epoch - 1;
    assert_eq!(
        pq_attestation::validate(&seen_attestations(), &store, &early, 0, now),
        Outcome::Ignore(IgnoreReason::BeforePqUpgrade)
    );
}

/// The voted block's state is advanced into a new epoch for that epoch's
/// committees, rather than read past its own.
#[test]
fn a_vote_in_the_epoch_after_the_heads_reads_that_epochs_committees() {
    let mut scene = scene();
    let slot = preset::slots_per_epoch();
    chain::tick_to(&mut scene.store, slot, &scene.config);
    let advanced =
        crate::beacon::block_production::advance_to_slot(scene.state(), slot, &scene.config)
            .expect("the head advances");
    let root = scene.head().root;
    let data = AttestationData {
        slot,
        index: 0,
        beacon_block_root: root,
        source: advanced.current_justified_checkpoint(),
        target: crate::beacon::containers::Checkpoint { epoch: 1, root },
    };
    let votes = chain::single_attestations(&advanced, data, &scene.signers, |_| true);
    // A forged vote does not get the state advanced.
    let mut forged = votes[0].clone();
    forged.signature.0[77] ^= 1;
    assert_eq!(
        scene.judge_vote(&forged),
        Outcome::Reject(RejectReason::BadSignature)
    );
    let advanced_state = CacheKey::CheckpointState { epoch: 1, root };
    assert!(scene.store.cached_state(advanced_state).is_none());
    for vote in votes {
        assert_eq!(scene.judge_vote(&vote), Outcome::Accept);
    }
    assert!(scene.store.cached_state(advanced_state).is_some());
}

/// A vote whose block's state has left the store's cache is judged on the
/// state read back from storage, but only once its signature verified under
/// the head's key, so a forged vote cannot ask for one. A forged one is ignored
/// rather than rejected: the head's key only stands in for the voted block's.
#[test]
fn votes_are_judged_on_states_read_back_from_storage() {
    let scene = scene();
    let voted = &scene.links[2];
    let head_root = scene.store.head().unwrap();
    assert_ne!(voted.root, head_root);
    let data = chain::attestation_data(&voted.post, voted.post.slot(), voted.root);
    let votes = chain::single_attestations(&voted.post, data, &scene.signers, |_| true);
    let evict = || {
        let filler = Arc::new(scene.state().clone());
        for epoch in 1_000..1_100 {
            let key = CacheKey::CheckpointState {
                epoch,
                root: Root::ZERO,
            };
            scene.store.cache_state(key, filler.clone());
        }
    };
    let cached = |root: Root| {
        scene
            .store
            .cached_state(CacheKey::BlockState(root))
            .is_some()
    };

    // Until its write lands a state is also read from the write buffer, which
    // does not bring it back to the cache.
    for root in [voted.root, head_root] {
        evict();
        while !cached(root) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            scene.store.get_state(&root).unwrap();
        }
    }
    evict();
    assert!(!cached(voted.root) && !cached(head_root));
    let mut forged = votes[0].clone();
    forged.signature.0[77] ^= 1;
    assert_eq!(
        scene.judge_vote(&forged),
        Outcome::Ignore(IgnoreReason::StateUnavailable)
    );
    assert!(cached(head_root), "the key is the head's");
    assert!(!cached(voted.root), "nothing was read for a forged vote");

    assert_eq!(scene.judge_vote(&votes[0]), Outcome::Accept);
    assert!(cached(voted.root));
}

/// A block stored before its state is one still importing, which its votes
/// wait for rather than read anything back.
#[test]
fn a_vote_for_a_block_still_importing_has_no_state_to_read() {
    let mut scene = scene();
    let slot = scene.state().slot() + 1;
    let next = chain::build_block(
        scene.state(),
        slot,
        &scene.signers,
        &Contents::default(),
        &scene.config,
    );
    let data = chain::attestation_data(&next.post, slot, next.root);
    let votes = chain::single_attestations(&next.post, data, &scene.signers, |_| true);
    assert_eq!(
        scene.judge_vote(&votes[0]),
        Outcome::Ignore(IgnoreReason::UnknownBlock)
    );
    scene
        .store
        .insert_pending_block(next.root, next.block.clone())
        .unwrap();
    assert_eq!(
        scene.judge_vote(&votes[0]),
        Outcome::Ignore(IgnoreReason::StateUnavailable)
    );
}

// ---------------------------------------------------------------------------
// Slashings
// ---------------------------------------------------------------------------

/// A double vote by `first` and `second`'s shared indices.
fn attester_slashing(
    scene: &Scene,
    first: &[ValidatorIndex],
    second: &[ValidatorIndex],
) -> pq::AttesterSlashing {
    chain::double_vote(scene.state(), scene.data(), &scene.signers, first, second)
}

#[test]
fn attester_slashings_are_judged_signature_by_signature() {
    let scene = scene();
    let judge = |slashing: pq::AttesterSlashing| {
        scene.judge(&BeaconOperation::PqAttesterSlashing(Box::new(slashing)))
    };
    let valid = attester_slashing(&scene, &[1, 2, 3], &[2, 3, 4]);
    assert_eq!(judge(valid.clone()), Outcome::Accept);

    // One bad signature among the good ones, of an index outside the
    // intersection at that.
    let mut forged = valid.clone();
    let signatures: Vec<XmssSignature> = {
        let mut signatures: Vec<XmssSignature> =
            forged.attestation_1.signature.iter().cloned().collect();
        signatures[0].0[200] ^= 1;
        signatures
    };
    forged.attestation_1.signature = signatures.try_into().expect("as many as before");
    assert_eq!(judge(forged), Outcome::Reject(RejectReason::BadSignature));

    // One signature short.
    let mut short = valid.clone();
    let signatures: Vec<XmssSignature> = short
        .attestation_2
        .signature
        .iter()
        .skip(1)
        .cloned()
        .collect();
    short.attestation_2.signature = signatures.try_into().expect("fewer than before");
    let invalid = Outcome::Reject(RejectReason::InvalidOperation);
    assert_eq!(judge(short), invalid);

    // Not slashable data, and nobody in both.
    let mut same = valid.clone();
    same.attestation_2 = same.attestation_1.clone();
    assert_eq!(judge(same), invalid);
    assert_eq!(
        judge(attester_slashing(&scene, &[1], &[2])),
        Outcome::Ignore(IgnoreReason::AlreadySeen),
        "an empty intersection has no unseen index"
    );
}

#[test]
fn an_attester_slashing_no_block_could_carry_is_rejected() {
    let scene = scene();
    let limit = preset::max_attester_slashing_signatures_per_block();
    let of_size = |total: u64| {
        let half = total / 2;
        let unsigned = |count: u64| pq::IndexedAttestation {
            attesting_indices: (0..count).collect::<Vec<_>>().try_into().unwrap(),
            data: scene.data(),
            signature: Default::default(),
        };
        let slashing = pq::AttesterSlashing {
            attestation_1: unsigned(half),
            attestation_2: unsigned(total - half),
        };
        scene.judge(&BeaconOperation::PqAttesterSlashing(Box::new(slashing)))
    };
    let too_many = Outcome::Reject(RejectReason::TooManySignatures);
    assert_eq!(of_size(limit + 1), too_many);
    assert_ne!(of_size(limit), too_many);
}

#[test]
fn proposer_slashings_need_both_xmss_signatures() {
    let scene = scene();
    let proposer = 5;
    let slot = scene.state().slot();
    let domain = get_domain(scene.state(), constants::DOMAIN_BEACON_PROPOSER, None);
    let header = |body: u8, signer: ValidatorIndex| {
        let message = crate::beacon::containers::BeaconBlockHeader {
            slot,
            proposer_index: proposer,
            parent_root: scene.head().root,
            state_root: Root::ZERO,
            body_root: Root::repeat_byte(body),
        };
        let signature = scene.signers.sign(signer, message.hash_tree_root(), domain);
        pq::SignedBeaconBlockHeader { message, signature }
    };
    let judge = |first, second| {
        scene.judge(&BeaconOperation::PqProposerSlashing(Box::new(
            pq::ProposerSlashing {
                signed_header_1: first,
                signed_header_2: second,
            },
        )))
    };
    assert_eq!(
        judge(header(1, proposer), header(2, proposer)),
        Outcome::Accept
    );
    assert_eq!(
        judge(header(1, proposer), header(2, 6)),
        Outcome::Reject(RejectReason::BadSignature)
    );
    let same = header(1, proposer);
    assert_eq!(
        judge(same.clone(), same),
        Outcome::Reject(RejectReason::InvalidOperation)
    );
}

/// Evidence signed with BLS says nothing a PQ chain can check or include, and
/// was not wrong to send: ignored, like an exit, which is an execution
/// request at PQ.
#[test]
fn operations_of_the_earlier_forks_are_ignored_on_a_pq_head() {
    let scene = scene();
    let mut slashing = crate::beacon::containers::shared::ProposerSlashing::default();
    slashing.signed_header_2.message.state_root = Root::repeat_byte(1);
    let exit = crate::beacon::containers::shared::SignedVoluntaryExit {
        message: crate::beacon::containers::shared::VoluntaryExit {
            epoch: 0,
            validator_index: 1,
        },
        signature: Default::default(),
    };
    for operation in [
        BeaconOperation::ProposerSlashing(slashing),
        BeaconOperation::VoluntaryExit(exit),
    ] {
        assert_eq!(
            scene.judge(&operation),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
    }
}

// ---------------------------------------------------------------------------
// `payload_attestation_message`
// ---------------------------------------------------------------------------

#[test]
fn only_ptc_members_with_valid_signatures_vote_on_a_payload() {
    let scene = scene();
    let slot = scene.state().slot();
    let data = gloas::PayloadAttestationData {
        beacon_block_root: scene.head().root,
        slot,
        payload_present: true,
        blob_data_available: true,
    };
    let domain = get_domain(
        scene.state(),
        constants::DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(slot)),
    );
    let message = |validator_index, signer| pq::PayloadAttestationMessage {
        validator_index,
        data,
        signature: scene.signers.sign(signer, data.hash_tree_root(), domain),
    };
    let seen = SeenPayloadAttestations::new(NonZeroUsize::new(8).unwrap());
    let judge = |message: PayloadAttestationMessage| {
        payload_attestation::validate(&seen, &scene.store, &message, scene.at(slot))
    };
    let ptc = get_ptc(scene.state(), slot, &scene.config).expect("the slot's committee");
    assert_eq!(ptc.len(), preset::ptc_size_izar());
    let member = ptc[0];
    let outsider = (0..validators() as ValidatorIndex)
        .find(|index| !ptc.contains(index))
        .expect("a validator outside the committee");

    assert_eq!(judge(message(member, member).into()), Outcome::Accept);
    assert_eq!(
        judge(message(outsider, outsider).into()),
        Outcome::Reject(RejectReason::NotInPtc)
    );
    assert_eq!(
        judge(message(member, outsider).into()),
        Outcome::Reject(RejectReason::BadSignature)
    );
    // Gloas's container at a PQ slot, and PQ's at one before the fork.
    let bls = gloas::PayloadAttestationMessage {
        validator_index: member,
        data,
        signature: Default::default(),
    };
    assert_eq!(
        judge(bls.into()),
        Outcome::Reject(RejectReason::BadSignature)
    );
}

#[test]
fn a_pq_payload_vote_for_a_slot_before_the_upgrade_is_rejected() {
    let (anchor, config, signers, store) = crossing();
    let slot = fork_choice::get_current_slot(&store, &config) - 1;
    let data = gloas::PayloadAttestationData {
        beacon_block_root: anchor.root,
        slot,
        payload_present: true,
        blob_data_available: true,
    };
    let message = pq::PayloadAttestationMessage {
        validator_index: 0,
        data,
        signature: signers.sign(0, data.hash_tree_root(), [0; 32]),
    };
    assert_eq!(
        payload_attestation::validate(
            &SeenPayloadAttestations::new(NonZeroUsize::new(8).unwrap()),
            &store,
            &message.into(),
            slot_start_ms(&store, slot) + 100,
        ),
        Outcome::Reject(RejectReason::PrePqSlot)
    );
}

// ---------------------------------------------------------------------------
// The builder market
// ---------------------------------------------------------------------------

const FEE_RECIPIENT: ExecutionAddress = ExecutionAddress::repeat_byte(0x11);
const GAS_LIMIT: u64 = 30_000_000;

/// The head's state with a funded builder, whose deposit is finalized, in the
/// cache gossip reads; and the preferences and parent payload a bid for the
/// next slot is judged against.
fn bid_scene() -> (Scene, BuilderMarket, gloas::ExecutionPayloadBid) {
    let mut scene = scene();
    let root = scene.head().root;
    let mut state = scene.state().clone();
    let BeaconState::Pq(inner) = &mut state else {
        unreachable!("a PQ chain")
    };
    inner.builders.push(pq::BuilderRecord {
        pubkey: scene.signers.pubkey(builder_signer()),
        version: constants::PAYLOAD_BUILDER_VERSION,
        execution_address: ExecutionAddress::repeat_byte(0x22),
        balance: 100_000_000_000,
        deposit_epoch: 0,
        withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
    });
    inner.finalized_checkpoint.epoch = 1;
    state.apply_pending_mutations();
    scene
        .store
        .cache_state(CacheKey::BlockState(root), Arc::new(state.clone()));
    scene
        .store
        .set_head_payload_status(root, PayloadStatus::Empty);

    let slot = state.slot() + 1;
    let market = BuilderMarket::default();
    let dependent_root =
        proposer_preferences::dependent_root_at(&state, root, slot).expect("in the window");
    let preferences = signed_preferences(
        &scene,
        &state,
        gloas::ProposerPreferences {
            dependent_root,
            proposal_slot: slot,
            validator_index: fixed_proposer(&state, slot, &scene.config).expect("in the window"),
            fee_recipient: FEE_RECIPIENT,
            target_gas_limit: GAS_LIMIT,
        },
        None,
    );
    assert!(market.record_preferences(preferences, slot - 1));
    let family = state.gloas_family().expect("a PQ state");
    let parent_block_hash = *family.latest_block_hash;
    record_verified_payload(
        &mut scene.store,
        &market,
        0,
        crate::beacon::builder_market::test_support::envelope_with_gas_limit(
            parent_block_hash,
            GAS_LIMIT,
            Root::repeat_byte(0x77),
            vec![],
        ),
    );
    let bid = gloas::ExecutionPayloadBid {
        parent_block_hash,
        parent_block_root: root,
        block_hash: ExecutionBlockHash::repeat_byte(0x33),
        prev_randao: get_randao_mix(&state, get_current_epoch(&state)),
        fee_recipient: FEE_RECIPIENT,
        gas_limit: GAS_LIMIT,
        builder_index: 0,
        slot,
        value: 1,
        ..Default::default()
    };
    scene.links.last_mut().expect("the head").post = state;
    (scene, market, bid)
}

/// `preferences` signed by the validator they name, or by `signer`.
fn signed_preferences(
    scene: &Scene,
    state: &BeaconState,
    preferences: gloas::ProposerPreferences,
    signer: Option<ValidatorIndex>,
) -> SignedProposerPreferences {
    let domain = proposer_preferences::proposer_preferences_domain(
        &scene.config,
        state.genesis_validators_root(),
        compute_epoch_at_slot(preferences.proposal_slot),
    );
    let signer = signer.unwrap_or(preferences.validator_index);
    let signature = scene
        .signers
        .sign(signer, preferences.hash_tree_root(), domain);
    pq::SignedProposerPreferences {
        message: preferences,
        signature,
    }
    .into()
}

#[test]
fn a_bid_is_judged_on_its_builders_xmss_signature() {
    let (scene, market, bid) = bid_scene();
    let domain = get_domain(scene.state(), constants::DOMAIN_BEACON_BUILDER, None);
    let signed = |signer| pq::SignedExecutionPayloadBid {
        message: bid.clone(),
        signature: scene.signers.sign(signer, bid.hash_tree_root(), domain),
    };
    // Late in the slot before: past its payload attestation deadline.
    let now = slot_start_ms(&scene.store, bid.slot) - 100;
    let judge = |signed: SignedExecutionPayloadBid| {
        execution_payload_bid::validate(&market, &scene.store, &signed, now)
    };
    let valid = SignedExecutionPayloadBid::from(signed(builder_signer()));
    assert_eq!(judge(valid.clone()), Outcome::Accept);
    let bad_signature = Outcome::Reject(RejectReason::BadSignature);
    assert_eq!(judge(signed(0).into()), bad_signature);
    // Gloas's container at a PQ slot: no BLS key could sign it.
    let bls = gloas::SignedExecutionPayloadBid {
        message: bid.clone(),
        signature: Default::default(),
    };
    assert_eq!(judge(bls.into()), bad_signature);

    // Recorded, it sets the bar for the slot and parent.
    assert!(market.record_bid(valid.clone()));
    assert_eq!(
        market.bids_for(bid.slot, bid.parent_block_root, bid.parent_block_hash),
        vec![valid.clone()]
    );
    assert_eq!(judge(valid), Outcome::Ignore(IgnoreReason::NotHighestBid));
}

#[test]
fn preferences_are_judged_on_the_proposers_xmss_signature() {
    let (scene, market, bid) = bid_scene();
    let state = scene.state();
    let slot = bid.slot + 1;
    let preferences = gloas::ProposerPreferences {
        dependent_root: proposer_preferences::dependent_root_at(state, scene.head().root, slot)
            .expect("in the window"),
        proposal_slot: slot,
        validator_index: fixed_proposer(state, slot, &scene.config).expect("in the window"),
        fee_recipient: FEE_RECIPIENT,
        target_gas_limit: GAS_LIMIT,
    };
    let judge = |signed: SignedProposerPreferences| {
        proposer_preferences::validate(&market, &scene.store, &signed, scene.at(bid.slot))
    };
    let signed =
        |preferences, signer| signed_preferences(&scene, scene.state(), preferences, signer);
    assert_eq!(judge(signed(preferences.clone(), None)), Outcome::Accept);
    let other = (preferences.validator_index + 1) % validators() as u64;
    assert_eq!(
        judge(signed(preferences.clone(), Some(other))),
        Outcome::Reject(RejectReason::BadSignature)
    );
    let mut usurped = preferences.clone();
    usurped.validator_index = other;
    assert_eq!(
        judge(signed(usurped, None)),
        Outcome::Reject(RejectReason::WrongProposer)
    );
    let mut elsewhere = preferences;
    elsewhere.dependent_root = Root::repeat_byte(0xdd);
    assert_eq!(
        judge(signed(elsewhere, None)),
        Outcome::Ignore(IgnoreReason::UnknownBlock)
    );
}

/// The upgrade draws its epoch's proposers again, so nobody can have signed
/// for a slot they knew to be theirs.
#[test]
fn preferences_for_the_upgrade_epoch_are_ignored() {
    let (anchor, config, _, mut store) = crossing();
    let fork_epoch = config.fork_epoch(ForkName::Pq);
    chain::tick_to(&mut store, compute_start_slot_at_epoch(fork_epoch), &config);
    let judge = |epoch| {
        let signed = pq::SignedProposerPreferences {
            message: gloas::ProposerPreferences {
                dependent_root: anchor.root,
                proposal_slot: compute_start_slot_at_epoch(epoch) + 2,
                ..Default::default()
            },
            signature: XmssSignature::default(),
        };
        proposer_preferences::validate(
            &BuilderMarket::default(),
            &store,
            &signed.into(),
            slot_start_ms(&store, compute_start_slot_at_epoch(fork_epoch)) + 100,
        )
    };
    let upgrade_epoch = Outcome::Ignore(IgnoreReason::UpgradeEpoch);
    assert_eq!(judge(fork_epoch), upgrade_epoch);
    assert_ne!(judge(fork_epoch + 1), upgrade_epoch);
}

// ---------------------------------------------------------------------------
// `execution_payload`
// ---------------------------------------------------------------------------

#[test]
fn an_envelope_is_judged_on_its_proposers_xmss_signature() {
    let config = config();
    let signers = Signers::new(validators(), 16, preset::slots_per_epoch());
    let anchor = chain::genesis(&signers, &config, &[]);
    let mut requests = pq::ExecutionRequests::default();
    requests.builder_exits.push(Default::default()).unwrap();
    let (link, envelope) = chain::build_revealed(
        &anchor.post,
        1,
        &signers,
        &Contents::default(),
        Parent::Empty,
        &requests,
        &config,
    );
    let mut store = chain::store(&anchor, &config);
    chain::import(&mut store, &link, &config);
    let judge = |envelope: &SignedExecutionPayloadEnvelope| {
        envelope::validate(&seen_envelopes(), &store, envelope)
    };
    assert_eq!(judge(&envelope), Outcome::Accept);

    let signed = envelope.as_pq().expect("PQ's container").clone();
    let edit = |edit: &dyn Fn(&mut pq::SignedExecutionPayloadEnvelope)| {
        let mut signed = signed.clone();
        edit(&mut signed);
        judge(&SignedExecutionPayloadEnvelope::Pq(Box::new(signed)))
    };
    assert_eq!(
        edit(&|signed| signed.signature.0[50] ^= 1),
        Outcome::Reject(RejectReason::BadSignature)
    );
    // The exit request is part of what the bid committed to.
    assert_eq!(
        edit(&|signed| signed.message.execution_requests = Default::default()),
        Outcome::Reject(RejectReason::ExecutionRequestsRootMismatch)
    );
    // The same payload in heze's container, which no PQ block commits to.
    let heze = heze::SignedExecutionPayloadEnvelope {
        message: heze::ExecutionPayloadEnvelope {
            payload: signed.message.payload.clone(),
            execution_requests: Default::default(),
            builder_index: signed.message.builder_index,
            beacon_block_root: signed.message.beacon_block_root,
            parent_beacon_block_root: signed.message.parent_beacon_block_root,
        },
        signature: Default::default(),
    };
    assert_eq!(
        judge(&SignedExecutionPayloadEnvelope::Heze(heze)),
        Outcome::Reject(RejectReason::ExecutionRequestsRootMismatch)
    );
}

/// `verify_backfilled_execution_payload_envelope_signature`: checked against
/// any later state while the signer's key is known there, and left unchecked
/// for a block from before the upgrade, whose BLS keys a PQ state has not.
#[test]
fn a_backfilled_envelopes_signature_is_checked_when_its_key_is_known() {
    use crate::beacon::stf::gloas::verify_backfilled_execution_payload_envelope_signature as check;

    let config = config();
    let signers = Signers::new(validators(), 16, preset::slots_per_epoch());
    let anchor = chain::genesis(&signers, &config, &[]);
    let (link, envelope) = chain::build_revealed(
        &anchor.post,
        1,
        &signers,
        &Contents::default(),
        Parent::Empty,
        &Default::default(),
        &config,
    );
    let later =
        crate::beacon::block_production::advance_to_slot(&link.post, 5, &config).expect("advances");
    check(&later, &link.block, &envelope, &config).expect("the proposer's signature");

    let mut forged = envelope.as_pq().expect("PQ's container").clone();
    forged.signature.0[50] ^= 1;
    let forged = SignedExecutionPayloadEnvelope::Pq(Box::new(forged));
    check(&later, &link.block, &forged, &config).expect_err("an altered signature");

    // A builder the registry does not hold at that index.
    let mut foreign = envelope.as_pq().expect("PQ's container").clone();
    foreign.message.builder_index = 3;
    let foreign = SignedExecutionPayloadEnvelope::Pq(Box::new(foreign));
    check(&later, &link.block, &foreign, &config).expect("an unknown key is not checked");

    let after = config.clone().with_fork_epoch(ForkName::Pq, 1);
    check(&later, &link.block, &forged, &after).expect("a block from before the upgrade");
}
