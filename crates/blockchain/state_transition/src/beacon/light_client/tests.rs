use super::*;
use crate::beacon::containers::altair::{SyncAggregate, SyncCommitteeBits};
use crate::beacon::containers::shared::Checkpoint;
use crate::beacon::helpers::test_state::{secret_key_for, sign_for, with_validators_at};
use crate::beacon::primitives::BlsSignature;

/// The forks with light client data, oldest first.
const FORKS: [ForkName; 8] = [
    ForkName::Altair,
    ForkName::Bellatrix,
    ForkName::Capella,
    ForkName::Deneb,
    ForkName::Electra,
    ForkName::Fulu,
    ForkName::Gloas,
    ForkName::Heze,
];

/// Every generalized index and its depth, as the specification's documents
/// print them. Written out rather than read from the constants under test.
struct Published {
    finality: (u64, usize),
    current_sync_committee: (u64, usize),
    next_sync_committee: (u64, usize),
    execution: Option<(u64, usize)>,
}

fn published(fork: ForkName) -> Published {
    let (finality, current_sync_committee, next_sync_committee) = match fork {
        ForkName::Electra | ForkName::Fulu => ((169, 7), (86, 6), (87, 6)),
        // Heze keeps gloas's indices: its retired fields are inactive gaps.
        ForkName::Gloas | ForkName::Heze => ((735, 9), (2945, 11), (2946, 11)),
        _ => ((105, 6), (54, 5), (55, 5)),
    };
    let execution = match fork {
        ForkName::Altair | ForkName::Bellatrix => None,
        ForkName::Gloas | ForkName::Heze => Some((2856, 11)),
        _ => Some((25, 4)),
    };
    Published {
        finality,
        current_sync_committee,
        next_sync_committee,
        execution,
    }
}

/// A network that has been on `fork` since genesis and schedules nothing after.
fn config_on(fork: ForkName) -> Config {
    ForkName::ALL
        .into_iter()
        .fold(Config::active(), |config, scheduled| {
            let epoch = if scheduled <= fork { 0 } else { u64::MAX };
            config.with_fork_epoch(scheduled, epoch)
        })
}

/// Distinct signing keys in a committee, which its seats repeat.
const SIGNERS: usize = 4;

/// A committee whose seat `i` is held by validator `first + i % SIGNERS`.
fn committee(first: usize) -> SyncCommittee {
    let pubkeys: Vec<BlsPubkey> = (0..SIGNERS)
        .map(|index| BlsPubkey(secret_key_for(first + index).sk_to_pk().to_bytes()))
        .collect();
    let seats = (0..preset::sync_committee_size())
        .map(|seat| pubkeys[seat % SIGNERS])
        .collect::<Vec<_>>();
    SyncCommittee {
        pubkeys: seats.try_into().unwrap(),
        aggregate_pubkey: bls::eth_aggregate_pubkeys(&pubkeys).unwrap(),
    }
}

/// The first `participants` seats of [`committee`]`(first)`, signing `root`.
fn aggregate(
    first: usize,
    participants: usize,
    root: Root,
    fork: ForkName,
    config: &Config,
) -> SyncAggregate {
    let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, config.fork_version(fork), Root::ZERO);
    let signing_root = compute_signing_root(root, domain);
    let shares: Vec<BlsSignature> = (0..SIGNERS)
        .map(|index| sign_for(first + index, signing_root))
        .collect();
    let mut sync_committee_bits = SyncCommitteeBits::default();
    let mut signatures = Vec::new();
    for seat in 0..participants {
        sync_committee_bits.set(seat, true).unwrap();
        signatures.push(shares[seat % SIGNERS]);
    }
    SyncAggregate {
        sync_committee_bits,
        sync_committee_signature: bls::aggregate(&signatures).unwrap(),
    }
}

/// An unsigned block of `fork`, with an execution payload no field of which is
/// another's.
fn block(
    fork: ForkName,
    slot: Slot,
    parent_root: Root,
    state_root: Root,
    sync_aggregate: &SyncAggregate,
) -> SignedBeaconBlock {
    macro_rules! signed {
        ($variant:ident, $container:ident, $body:expr) => {
            SignedBeaconBlock::$variant(containers::$container::SignedBeaconBlock {
                message: containers::$container::BeaconBlock {
                    slot,
                    proposer_index: 1,
                    parent_root,
                    state_root,
                    body: $body,
                },
                signature: Default::default(),
            })
        };
    }
    macro_rules! with_payload {
        ($variant:ident, $container:ident) => {{
            let mut body = containers::$container::BeaconBlockBody::empty();
            body.sync_aggregate = sync_aggregate.clone();
            body.execution_payload.parent_hash = Root::repeat_byte(0xa0);
            body.execution_payload.block_hash = Root::repeat_byte(0xa1);
            body.execution_payload.block_number = slot;
            body.execution_payload.transactions =
                vec![vec![7; 3].try_into().unwrap()].try_into().unwrap();
            signed!($variant, $container, body)
        }};
    }
    match fork {
        ForkName::Altair => signed!(
            Altair,
            altair,
            containers::altair::BeaconBlockBody {
                sync_aggregate: sync_aggregate.clone(),
                ..Default::default()
            }
        ),
        ForkName::Bellatrix => with_payload!(Bellatrix, bellatrix),
        ForkName::Capella => with_payload!(Capella, capella),
        ForkName::Deneb => with_payload!(Deneb, deneb),
        ForkName::Electra => with_payload!(Electra, electra),
        ForkName::Fulu => with_payload!(Fulu, electra),
        ForkName::Gloas => {
            let mut body = containers::gloas::BeaconBlockBody::empty();
            body.sync_aggregate = sync_aggregate.clone();
            let bid = &mut body.signed_execution_payload_bid;
            bid.message.parent_block_hash = Root::repeat_byte(0xa0);
            bid.message.block_hash = Root::repeat_byte(0xa1);
            bid.signature = BlsSignature([0xa2; 96]);
            signed!(Gloas, gloas, body)
        }
        ForkName::Heze => {
            let mut body = containers::heze::BeaconBlockBody::empty();
            body.sync_aggregate = sync_aggregate.clone();
            let bid = &mut body.signed_execution_payload_bid;
            bid.message.parent_block_hash = Root::repeat_byte(0xa0);
            bid.message.block_hash = Root::repeat_byte(0xa1);
            bid.signature = BlsSignature([0xa2; 96]);
            signed!(Heze, heze, body)
        }
        ForkName::Phase0 | ForkName::Lean => unreachable!("{fork} has no light client data"),
    }
}

/// A block and its immediate post-state, which agree with each other without
/// the state transition having run.
fn block_and_state(
    fork: ForkName,
    slot: Slot,
    parent_root: Root,
    finalized: Checkpoint,
    sync_aggregate: &SyncAggregate,
) -> (SignedBeaconBlock, BeaconState) {
    let mut state = with_validators_at(fork, 4);
    *state.slot_mut() = slot;
    *state.finalized_checkpoint_mut() = finalized;
    let (current, next) = state.sync_committees_mut().unwrap();
    *current = committee(0);
    *next = committee(SIGNERS);
    let body_root = block(fork, slot, parent_root, Root::ZERO, sync_aggregate).body_root();
    *state.latest_block_header_mut() = BeaconBlockHeader {
        slot,
        proposer_index: 1,
        parent_root,
        state_root: Root::ZERO,
        body_root,
    };
    let state_root = state.hash_tree_root();
    (
        block(fork, slot, parent_root, state_root, sync_aggregate),
        state,
    )
}

/// Three blocks of one sync committee period: a trusted one, the one that
/// finalizes after it, and the one whose state finalizes that and which the
/// committee signs. Everything a full node needs for a bootstrap and an update.
struct Chain {
    config: Config,
    trusted: (SignedBeaconBlock, BeaconState),
    finalized: SignedBeaconBlock,
    attested: (SignedBeaconBlock, BeaconState),
    signature: (SignedBeaconBlock, BeaconState),
}

impl Chain {
    fn new(fork: ForkName, participants: usize) -> Self {
        let config = config_on(fork);
        let epoch = preset::slots_per_epoch();
        let unsigned = SyncAggregate::default();
        let build = |slot, parent_root, finalized, aggregate: &SyncAggregate| {
            block_and_state(fork, slot, parent_root, finalized, aggregate)
        };

        let trusted = build(
            epoch,
            Root::repeat_byte(1),
            Checkpoint::default(),
            &unsigned,
        );
        let trusted_root = trusted.0.message_hash_tree_root();
        let (finalized, _) = build(2 * epoch, trusted_root, Checkpoint::default(), &unsigned);
        let finalized_root = finalized.message_hash_tree_root();
        let checkpoint = Checkpoint {
            epoch: 2,
            root: finalized_root,
        };
        let attested = build(4 * epoch, finalized_root, checkpoint, &unsigned);
        let attested_root = attested.0.message_hash_tree_root();
        let signed = aggregate(0, participants, attested_root, fork, &config);
        let signature = build(4 * epoch + 1, attested_root, checkpoint, &signed);
        Self {
            config,
            trusted,
            finalized,
            attested,
            signature,
        }
    }

    fn full(fork: ForkName) -> Self {
        Self::new(fork, preset::sync_committee_size())
    }

    fn store(&self) -> LightClientStore {
        let (block, state) = &self.trusted;
        let bootstrap = create_light_client_bootstrap(state, block).unwrap();
        initialize_light_client_store(block.message_hash_tree_root(), &bootstrap, &self.config)
            .unwrap()
    }

    fn update(&self, finalized: Option<&SignedBeaconBlock>) -> LightClientUpdate {
        let (block, state) = &self.signature;
        let (attested_block, attested_state) = &self.attested;
        create_light_client_update(
            state,
            block,
            attested_state,
            attested_block,
            finalized,
            &self.config,
        )
        .unwrap()
    }
}

/// Checks that `branch` proves `leaf` at `gindex` in a vector of
/// `schema_depth` nodes, and that nothing else about it does.
#[track_caller]
fn proves_only_its_leaf(
    what: &str,
    leaf: Bytes32,
    branch: &[Bytes32],
    gindex: u64,
    schema_depth: usize,
    root: Root,
) {
    let proves = |leaf, branch: &[Bytes32], gindex, schema_depth, root| {
        is_valid_normalized_merkle_branch(leaf, branch, gindex, schema_depth, root)
    };
    assert!(
        proves(leaf, branch, gindex, schema_depth, root),
        "{what}: the branch does not prove its leaf"
    );

    let mut other_leaf = leaf;
    other_leaf.0[31] ^= 1;
    assert!(
        !proves(other_leaf, branch, gindex, schema_depth, root),
        "{what}: another leaf"
    );
    let mut other_root = root;
    other_root.0[0] ^= 1;
    assert!(
        !proves(leaf, branch, gindex, schema_depth, other_root),
        "{what}: another root"
    );

    // A changed sibling, or a padding node that is not zero.
    for node in 0..branch.len() {
        let mut changed = branch.to_vec();
        changed[node].0[7] ^= 1;
        assert!(
            !proves(leaf, &changed, gindex, schema_depth, root),
            "{what}: node {node} changed"
        );
    }

    // Every other index at this depth, one level up and down, and none at all.
    let depth = floorlog2(gindex);
    for bit in 0..depth {
        assert!(
            !proves(leaf, branch, gindex ^ (1 << bit), schema_depth, root),
            "{what}: bit {bit} of the index flipped"
        );
    }
    for wrong in [0, 1, gindex / 2, gindex * 2, gindex * 2 + 1] {
        assert!(
            !proves(leaf, branch, wrong, schema_depth, root),
            "{what}: at index {wrong}"
        );
    }

    // A branch that is not the schema's length, whichever end it differs at.
    let shorter_at_the_end = &branch[..branch.len() - 1];
    let shorter_in_front = &branch[1..];
    let longer_at_the_end = [branch, &[Bytes32::ZERO]].concat();
    let longer_in_front = [&[Bytes32::ZERO], branch].concat();
    for wrong in [
        shorter_at_the_end,
        shorter_in_front,
        &longer_at_the_end,
        &longer_in_front,
        &[],
    ] {
        assert!(
            !proves(leaf, wrong, gindex, schema_depth, root),
            "{what}: a branch of {} nodes",
            wrong.len()
        );
    }
    // In a schema with room for them, zeros in front are padding and anything
    // else there is not.
    assert!(proves(
        leaf,
        &longer_in_front,
        gindex,
        schema_depth + 1,
        root
    ));
    let mut nonzero_padding = longer_in_front;
    nonzero_padding[0].0[0] = 1;
    assert!(
        !proves(leaf, &nonzero_padding, gindex, schema_depth + 1, root),
        "{what}: nonzero padding"
    );
}

/// Every branch a fork's light client data carries proves exactly the field it
/// is for, at the index the specification publishes, both in its own schema and
/// once brought forward to each later one.
#[test]
fn every_fork_branch_proves_only_its_committed_leaf() {
    for fork in FORKS {
        let expected = published(fork);
        let chain = Chain::full(fork);
        let (block, state) = &chain.attested;
        let state_root = state.hash_tree_root();
        let (current, next) = state.sync_committees().unwrap();

        let proofs = LightClientStateProofs::new(state).unwrap();
        assert_eq!(proofs.state_root, state_root, "{fork}");
        let finalized_root = state.finalized_checkpoint().root;
        for (what, leaf, branch, (gindex, depth)) in [
            (
                "current_sync_committee",
                current.hash_tree_root(),
                &proofs.current_sync_committee_branch,
                expected.current_sync_committee,
            ),
            (
                "next_sync_committee",
                next.hash_tree_root(),
                &proofs.next_sync_committee_branch,
                expected.next_sync_committee,
            ),
            (
                "finalized_root",
                finalized_root,
                &proofs.finality_branch,
                expected.finality,
            ),
        ] {
            let what = format!("{fork} {what}");
            proves_only_its_leaf(&what, leaf, branch, gindex, depth, state_root);
        }
        assert_eq!(
            StateGindices::of(fork),
            StateGindices {
                finalized_root: expected.finality.0,
                current_sync_committee: expected.current_sync_committee.0,
                next_sync_committee: expected.next_sync_committee.0,
            },
            "{fork}"
        );

        let header = block_to_light_client_header(block);
        assert_eq!(header.fork_name(), fork);
        assert_eq!(
            header.beacon().hash_tree_root(),
            block.message_hash_tree_root()
        );
        let execution = match &header {
            LightClientHeader::Altair(_) | LightClientHeader::Bellatrix(_) => None,
            LightClientHeader::Capella(header) => Some((
                header.execution.hash_tree_root(),
                header.execution_branch.to_vec(),
            )),
            LightClientHeader::Deneb(header)
            | LightClientHeader::Electra(header)
            | LightClientHeader::Fulu(header) => Some((
                header.execution.hash_tree_root(),
                header.execution_branch.to_vec(),
            )),
            LightClientHeader::Gloas(header) | LightClientHeader::Heze(header) => {
                // The payload the block builds on, not the one its bid is for.
                assert_eq!(header.execution_block_hash, Root::repeat_byte(0xa0));
                Some((
                    header.execution_block_hash,
                    header.execution_branch.to_vec(),
                ))
            }
        };
        assert_eq!(execution.is_some(), expected.execution.is_some(), "{fork}");
        if let (Some((leaf, branch)), Some((gindex, depth))) = (execution, expected.execution) {
            proves_only_its_leaf(
                &format!("{fork} execution"),
                leaf,
                &branch,
                gindex,
                depth,
                header.beacon().body_root,
            );
        }
        assert!(
            is_valid_light_client_header(&header, &chain.config),
            "{fork}"
        );

        for later in FORKS.into_iter().filter(|later| *later > fork) {
            upgraded_branches_prove_the_same_leaves(&chain, fork, later);
        }
    }
}

/// `chain`'s update brought forward from `fork` to `later`: each branch still
/// proves its leaf at `fork`'s index, behind zeros that have to stay zero.
fn upgraded_branches_prove_the_same_leaves(chain: &Chain, fork: ForkName, later: ForkName) {
    let config = &chain.config;
    let original = chain.update(Some(&chain.finalized));
    let update = upgrade_light_client_data(original.clone(), later, config).unwrap();
    assert_eq!(update.fork_name(), later);
    let expected = published(fork);
    let schema = published(later);
    let attested = update.attested_beacon();
    let what = format!("{fork} data in {later}'s schema");

    proves_only_its_leaf(
        &format!("{what}: finality"),
        update.finalized_beacon().hash_tree_root(),
        update.finality_branch(),
        expected.finality.0,
        schema.finality.1,
        attested.state_root,
    );
    proves_only_its_leaf(
        &format!("{what}: next_sync_committee"),
        update.next_sync_committee().hash_tree_root(),
        update.next_sync_committee_branch(),
        expected.next_sync_committee.0,
        schema.next_sync_committee.1,
        attested.state_root,
    );

    let header = update.attested_header();
    assert!(is_valid_light_client_header(&header, config), "{what}");
    assert_eq!(
        get_lc_execution_root(&header, config),
        get_lc_execution_root(&original.attested_header(), config),
        "{what}"
    );
    let (LightClientHeader::Gloas(header) | LightClientHeader::Heze(header)) = header else {
        return;
    };
    // Gloas data in heze's schema is gloas's own, checked above.
    if fork >= ForkName::Gloas {
        return;
    }
    let (block_hash, gindex) = match fork {
        ForkName::Altair | ForkName::Bellatrix => {
            // Nothing was proven before capella, so nothing may be claimed.
            assert!(header.execution_block_hash.is_zero(), "{what}");
            let mut claimed = header.clone();
            claimed.execution_block_hash = Root::repeat_byte(1);
            assert!(!is_valid_light_client_header(
                &LightClientHeader::Gloas(claimed),
                config
            ));
            let mut claimed = header;
            claimed.execution_branch[10] = Root::repeat_byte(1);
            assert!(!is_valid_light_client_header(
                &LightClientHeader::Gloas(claimed),
                config
            ));
            return;
        }
        ForkName::Capella => (Root::repeat_byte(0xa1), 412),
        _ => (Root::repeat_byte(0xa1), 812),
    };
    assert_eq!(header.execution_block_hash, block_hash, "{what}");
    proves_only_its_leaf(
        &format!("{what}: execution"),
        block_hash,
        &header.execution_branch,
        gindex,
        11,
        header.beacon.body_root,
    );
}

/// The node keeps a state's own root in its `latest_block_header`. The branches
/// are the specification's state's all the same.
#[test]
fn a_cached_state_root_does_not_change_the_proofs() {
    for fork in FORKS {
        let (_, mut state) = Chain::full(fork).attested;
        let proofs = LightClientStateProofs::new(&state).unwrap();
        state.latest_block_header_mut().state_root = proofs.state_root;
        assert_ne!(state.hash_tree_root(), proofs.state_root, "{fork}");
        assert_eq!(LightClientStateProofs::new(&state).unwrap(), proofs);
    }
    assert!(matches!(
        LightClientStateProofs::new(&with_validators_at(ForkName::Phase0, 4)),
        Err(Error::UnsupportedForFork { .. })
    ));
}

// -- Ranking -----------------------------------------------------------------

/// The specification's `is_better_update`, transcribed condition by condition
/// over the facts it reads, to check the rank against.
fn reference_is_better(new: &RankedFacts, old: &RankedFacts) -> bool {
    let period = compute_sync_committee_period_at_slot;
    let supermajority = |facts: &RankedFacts| facts.participants * 3 >= facts.committee_size * 2;
    if supermajority(new) != supermajority(old) {
        return supermajority(new);
    }
    if !supermajority(new) && new.participants != old.participants {
        return new.participants > old.participants;
    }
    let relevant = |facts: &RankedFacts| {
        facts.has_next_sync_committee && period(facts.attested_slot) == period(facts.signature_slot)
    };
    if relevant(new) != relevant(old) {
        return relevant(new);
    }
    if new.has_finality != old.has_finality {
        return new.has_finality;
    }
    if new.has_finality {
        let committee_finality =
            |facts: &RankedFacts| period(facts.finalized_slot) == period(facts.attested_slot);
        if committee_finality(new) != committee_finality(old) {
            return committee_finality(new);
        }
    }
    if new.participants != old.participants {
        return new.participants > old.participants;
    }
    if new.attested_slot != old.attested_slot {
        return new.attested_slot < old.attested_slot;
    }
    new.signature_slot < old.signature_slot
}

fn is_better(new: &RankedFacts, old: &RankedFacts) -> bool {
    UpdateRank::from(*new) > UpdateRank::from(*old)
}

/// The ranking is the specification's on every pair of a grid reaching each
/// criterion, never prefers both of two updates or one to itself, and settles
/// each of the eight criteria before any later one. Ranked from bare facts, so
/// that both presets' committee sizes are covered whichever is running.
#[test]
fn better_update_is_strict_and_obeys_every_tiebreaker() {
    // Two thirds of a committee, to the seat.
    for (committee_size, below, at) in [(512, 341, 342), (32, 21, 22)] {
        assert!(!has_sync_committee_supermajority(below, committee_size));
        assert!(has_sync_committee_supermajority(at, committee_size));
    }

    let period = preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
    for (committee_size, participation) in [(512, [1, 2, 341, 342, 512]), (32, [1, 2, 21, 22, 32])]
    {
        let mut grid = Vec::new();
        for participants in participation {
            for flags in 0..4u8 {
                for attested_slot in [period - 2, period, period + 1] {
                    for finalized_slot in [0, period - 8, period] {
                        for signature_delay in [1, 2, period] {
                            grid.push(RankedFacts {
                                participants,
                                committee_size,
                                has_next_sync_committee: flags & 1 != 0,
                                has_finality: flags & 2 != 0,
                                attested_slot,
                                finalized_slot,
                                signature_slot: attested_slot + signature_delay,
                            });
                        }
                    }
                }
            }
        }
        for new in &grid {
            assert!(!is_better(new, new), "{new:?} is better than itself");
            for old in &grid {
                assert_eq!(
                    is_better(new, old),
                    reference_is_better(new, old),
                    "{new:?} against {old:?}"
                );
                assert!(
                    !(is_better(new, old) && is_better(old, new)),
                    "{new:?} and {old:?} are each better than the other"
                );
            }
        }

        // A candidate that is no better leaves the incumbent in place, whatever
        // order they arrive in: the best ends up at the same rank.
        let best_of = |candidates: &mut dyn Iterator<Item = &RankedFacts>| {
            candidates
                .copied()
                .reduce(|best, candidate| {
                    if is_better(&candidate, &best) {
                        candidate
                    } else {
                        best
                    }
                })
                .map(UpdateRank::from)
        };
        assert_eq!(
            best_of(&mut grid.iter()),
            best_of(&mut grid.iter().rev()),
            "the best update depends on arrival order"
        );
        assert_eq!(
            best_of(&mut grid.iter()),
            grid.iter().copied().map(UpdateRank::from).max()
        );
    }

    // Each criterion decides although every later one says the opposite.
    let facts =
        |participants, has_next_sync_committee, finality: Option<Slot>, attested_slot, delay| {
            RankedFacts {
                participants,
                committee_size: 512,
                has_next_sync_committee,
                has_finality: finality.is_some(),
                attested_slot,
                finalized_slot: finality.unwrap_or(0),
                signature_slot: attested_slot + delay,
            }
        };
    let (early, late) = (period + 10, period + 11);
    let (this_period, last_period) = (Some(period), Some(period - 1));
    for (criterion, better, worse) in [
        (
            "supermajority",
            facts(342, false, None, late, 2),
            facts(341, true, this_period, early, 1),
        ),
        (
            "participation below a supermajority",
            facts(341, false, None, late, 2),
            facts(340, true, this_period, early, 1),
        ),
        (
            "a relevant next sync committee",
            facts(342, true, None, late, 2),
            facts(512, false, this_period, early, 1),
        ),
        (
            "a next sync committee signed in its own period",
            facts(342, true, None, late, 2),
            facts(512, true, this_period, early, period),
        ),
        (
            "any finality",
            facts(342, true, last_period, late, 2),
            facts(512, true, None, early, 1),
        ),
        (
            "sync committee finality",
            facts(342, true, this_period, late, 2),
            facts(512, true, last_period, early, 1),
        ),
        (
            "participation beyond a supermajority",
            facts(343, true, this_period, late, 2),
            facts(342, true, this_period, early, 1),
        ),
        (
            "an older attested slot",
            facts(342, true, this_period, early, 3),
            facts(342, true, this_period, late, 1),
        ),
        (
            "an older signature slot",
            facts(342, true, this_period, early, 1),
            facts(342, true, this_period, early, 2),
        ),
    ] {
        assert!(is_better(&better, &worse), "{criterion}");
        assert!(!is_better(&worse, &better), "{criterion}, the other way");
    }

    // The same through whole updates, which the facts are read out of.
    for fork in FORKS {
        let chain = Chain::full(fork);
        let with_finality = chain.update(Some(&chain.finalized));
        let without = chain.update(None);
        assert!(is_better_update(&with_finality, &without), "{fork}");
        assert!(!is_better_update(&without, &with_finality), "{fork}");
        assert!(
            !is_better_update(&with_finality, &with_finality.clone()),
            "{fork}: an equal update replaced the best one"
        );
        // Bringing an update forward does not move it in the ranking.
        let upgraded =
            upgrade_light_client_data(without.clone(), ForkName::Gloas, &chain.config).unwrap();
        assert_eq!(
            UpdateRank::of(&upgraded),
            UpdateRank::of(&without),
            "{fork}"
        );

        let half = preset::sync_committee_size() / 2;
        let poorly_signed = Chain::new(fork, half).update(Some(&chain.finalized));
        assert!(is_better_update(&without, &poorly_signed), "{fork}");
    }
}

// -- Deriving light client data ----------------------------------------------

#[test]
fn an_update_leaves_out_what_it_cannot_prove() {
    for fork in FORKS {
        let chain = Chain::full(fork);
        let update = chain.update(Some(&chain.finalized));
        assert!(is_finality_update(&update) && is_sync_committee_update(&update));
        assert_eq!(
            update.finalized_beacon().hash_tree_root(),
            chain.finalized.message_hash_tree_root()
        );

        let update = chain.update(None);
        assert!(!is_finality_update(&update), "{fork}");
        assert!(update.finalized_header().is_empty(), "{fork}");

        // Signed by the next period's committee.
        let (attested_block, attested_state) = &chain.attested;
        let period = preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
        let attested_root = attested_block.message_hash_tree_root();
        let signed = chain.signature.0.sync_aggregate().unwrap();
        let (block, state) =
            block_and_state(fork, period, attested_root, Checkpoint::default(), signed);
        let update = create_light_client_update(
            &state,
            &block,
            attested_state,
            attested_block,
            Some(&chain.finalized),
            &chain.config,
        )
        .unwrap();
        assert!(!is_sync_committee_update(&update), "{fork}");
        assert!(update.next_sync_committee().is_empty(), "{fork}");
        assert!(is_finality_update(&update), "{fork}");
    }
}

/// A genesis checkpoint is the zero root: the update proves that, next to an
/// empty header, and a light client takes it.
#[test]
fn an_update_finalizing_only_genesis_proves_the_zero_root() {
    for fork in FORKS {
        let config = config_on(fork);
        let epoch = preset::slots_per_epoch();
        let unsigned = SyncAggregate::default();
        let (genesis, _) = block_and_state(fork, 0, Root::ZERO, Checkpoint::default(), &unsigned);
        let mut chain = Chain::full(fork);
        chain.attested = block_and_state(
            fork,
            4 * epoch,
            Root::repeat_byte(3),
            Checkpoint::default(),
            &unsigned,
        );
        let attested_root = chain.attested.0.message_hash_tree_root();
        let signed = aggregate(
            0,
            preset::sync_committee_size(),
            attested_root,
            fork,
            &config,
        );
        chain.signature = block_and_state(
            fork,
            4 * epoch + 1,
            attested_root,
            Checkpoint::default(),
            &signed,
        );

        let update = chain.update(Some(&genesis));
        assert!(is_finality_update(&update), "{fork}");
        assert!(update.finalized_header().is_empty(), "{fork}");
        validate_light_client_update(&chain.store(), &update, 5 * epoch, Root::ZERO, &config)
            .unwrap();
    }
}

/// A chain whose first epoch after genesis is empty can finalize the genesis
/// block by its own root rather than as the zero root (consensus-specs #5707).
/// The update then carries genesis's own header, in every schema, and a light
/// client takes it.
#[test]
fn an_update_finalizing_genesis_by_its_root_carries_its_header() {
    for fork in FORKS {
        let config = config_on(fork);
        let epoch = preset::slots_per_epoch();
        let unsigned = SyncAggregate::default();
        let (genesis, _) = block_and_state(fork, 0, Root::ZERO, Checkpoint::default(), &unsigned);
        let checkpoint = Checkpoint {
            epoch: 2,
            root: genesis.message_hash_tree_root(),
        };
        let mut chain = Chain::full(fork);
        chain.attested =
            block_and_state(fork, 4 * epoch, Root::repeat_byte(3), checkpoint, &unsigned);
        let attested_root = chain.attested.0.message_hash_tree_root();
        let signed = aggregate(
            0,
            preset::sync_committee_size(),
            attested_root,
            fork,
            &config,
        );
        chain.signature = block_and_state(fork, 4 * epoch + 1, attested_root, checkpoint, &signed);

        let update = chain.update(Some(&genesis));
        assert!(is_finality_update(&update), "{fork}");
        assert!(!update.finalized_header().is_empty(), "{fork}");
        assert_eq!(
            update.finalized_beacon().hash_tree_root(),
            checkpoint.root,
            "{fork}"
        );
        validate_light_client_update(&chain.store(), &update, 5 * epoch, Root::ZERO, &config)
            .unwrap();

        // The same header brought forward to gloas keeps its execution root.
        let header = update.finalized_header();
        let upgraded = upgrade_light_client_data(header.clone(), ForkName::Gloas, &config).unwrap();
        assert!(is_valid_light_client_header(&upgraded, &config), "{fork}");
        assert_eq!(
            get_lc_execution_root(&upgraded, &config),
            get_lc_execution_root(&header, &config),
            "{fork}"
        );

        // Any other block is refused in its place.
        let (block, state) = &chain.signature;
        let (attested_block, attested_state) = &chain.attested;
        assert!(
            create_light_client_update(
                state,
                block,
                attested_state,
                attested_block,
                Some(&chain.finalized),
                &config,
            )
            .is_err(),
            "{fork}"
        );
    }
}

/// Each block has to come with its own immediate post-state, and the three
/// blocks have to be the ones the states name.
#[test]
fn light_client_data_is_refused_for_a_state_that_is_not_the_blocks() {
    for fork in FORKS {
        let chain = Chain::full(fork);
        let (trusted, trusted_state) = &chain.trusted;
        let (attested, attested_state) = &chain.attested;
        let (block, state) = &chain.signature;

        // Advanced over an empty slot.
        let mut advanced = trusted_state.clone();
        *advanced.slot_mut() += 1;
        assert!(create_light_client_bootstrap(&advanced, trusted).is_err());
        // Another block's, or a state that differs where the header cannot show.
        assert!(create_light_client_bootstrap(attested_state, trusted).is_err());
        let mut tampered = trusted_state.clone();
        *tampered.genesis_time_mut() += 1;
        assert!(create_light_client_bootstrap(&tampered, trusted).is_err());

        let update = |state, block, attested_state, attested, finalized| {
            create_light_client_update(
                state,
                block,
                attested_state,
                attested,
                Some(finalized),
                &chain.config,
            )
        };
        let finalized = &chain.finalized;
        assert!(update(state, block, attested_state, attested, finalized).is_ok());
        // Not the signature block's parent.
        assert!(update(state, block, trusted_state, trusted, finalized).is_err());
        // Not the block the attested state finalized.
        assert!(update(state, block, attested_state, attested, trusted).is_err());
        let mut tampered = attested_state.clone();
        *tampered.genesis_time_mut() += 1;
        assert!(update(state, block, &tampered, attested, finalized).is_err());
        let mut tampered = state.clone();
        *tampered.genesis_time_mut() += 1;
        assert!(update(&tampered, block, attested_state, attested, finalized).is_err());
        // Nobody signed the finalized block's parent.
        assert!(update(attested_state, attested, state, block, finalized).is_err());
    }
}

// -- The light client --------------------------------------------------------

#[test]
fn a_store_follows_an_update_to_its_finalized_header() {
    for fork in FORKS {
        let chain = Chain::full(fork);
        let mut store = chain.store();
        assert!(!is_next_sync_committee_known(&store));
        let update = chain.update(Some(&chain.finalized));
        let current_slot = update.signature_slot();
        process_light_client_update(&mut store, &update, current_slot, Root::ZERO, &chain.config)
            .unwrap();

        assert_eq!(store.finalized_header, update.finalized_header(), "{fork}");
        assert_eq!(store.optimistic_header, update.attested_header(), "{fork}");
        assert_eq!(store.next_sync_committee, committee(SIGNERS), "{fork}");
        assert_eq!(store.best_valid_update, None, "{fork}");
        assert_eq!(
            store.current_max_active_participants,
            preset::sync_committee_size() as u64
        );
    }
}

/// Short of two thirds an update moves the optimistic header alone, and is kept
/// for the day finality has stalled for longer than a period.
#[test]
fn a_store_falls_back_on_its_best_update_only_after_the_timeout() {
    let chain = Chain::new(ForkName::Gloas, preset::sync_committee_size() / 2);
    let mut store = chain.store();
    let update = chain.update(Some(&chain.finalized));
    let current_slot = update.signature_slot();
    process_light_client_update(&mut store, &update, current_slot, Root::ZERO, &chain.config)
        .unwrap();
    let trusted_slot = chain.trusted.0.slot();
    assert_eq!(store.finalized_header.beacon().slot, trusted_slot);
    assert_eq!(store.optimistic_header, update.attested_header());
    assert_eq!(store.best_valid_update.as_ref(), Some(&update));

    let timeout = trusted_slot + preset::update_timeout();
    let waiting = store.clone();
    process_light_client_store_force_update(&mut store, timeout).unwrap();
    assert_eq!(store, waiting, "the timeout has not passed yet");
    process_light_client_store_force_update(&mut store, timeout + 1).unwrap();
    assert_eq!(store.finalized_header, update.finalized_header());
    assert_eq!(store.best_valid_update, None);

    // With nothing finalized either, the attested header stands in for it.
    let mut store = chain.store();
    let update = chain.update(None);
    process_light_client_update(&mut store, &update, current_slot, Root::ZERO, &chain.config)
        .unwrap();
    process_light_client_store_force_update(&mut store, u64::MAX).unwrap();
    assert_eq!(store.finalized_header, update.attested_header());
}

/// Each condition `validate_light_client_update` makes is enough to refuse an
/// update on its own, and a refused update changes nothing in the store.
#[test]
fn an_update_failing_any_one_check_leaves_the_store_as_it_was() {
    let chain = Chain::full(ForkName::Gloas);
    let store = chain.store();
    let valid = chain.update(Some(&chain.finalized));
    let current_slot = valid.signature_slot();
    let LightClientUpdate::Gloas(inner) = &valid else {
        unreachable!("a gloas chain makes gloas updates");
    };
    let period = preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();

    let reject = |store: &LightClientStore,
                  expected: &str,
                  current_slot: Slot,
                  genesis_validators_root: Root,
                  change: &dyn Fn(&mut gloas::LightClientUpdate)| {
        let mut update = inner.clone();
        change(&mut update);
        let mut after = store.clone();
        let err = process_light_client_update(
            &mut after,
            &LightClientUpdate::Gloas(update),
            current_slot,
            genesis_validators_root,
            &chain.config,
        )
        .expect_err(expected);
        assert!(err.to_string().contains(expected), "{err}, not {expected}");
        assert_eq!(after, *store, "{expected}: the store changed");
    };
    let changed = |expected: &str, change: &dyn Fn(&mut gloas::LightClientUpdate)| {
        reject(&store, expected, u64::MAX, Root::ZERO, change);
    };

    changed("MIN_SYNC_COMMITTEE_PARTICIPANTS", &|update| {
        update.sync_aggregate = SyncAggregate::default();
    });
    changed("(update.attested_header)", &|update| {
        update.attested_header.execution_block_hash = Root::repeat_byte(0xa1);
    });
    changed("(update.attested_header)", &|update| {
        update.attested_header.execution_branch[0] = Root::ZERO;
    });
    let order = "current_slot >= update.signature_slot > update_attested_slot";
    reject(&store, order, current_slot - 1, Root::ZERO, &|_| {});
    changed(order, &|update| {
        update.signature_slot = update.attested_header.beacon.slot;
    });
    changed(order, &|update| {
        update.finalized_header.beacon.slot = update.attested_header.beacon.slot + 1;
    });
    // The store does not know the next period's committee yet.
    changed("update_signature_period", &|update| {
        update.signature_slot += period;
    });
    changed("LightClientHeader.empty()", &|update| {
        update.finality_branch = zero_branch();
    });
    // A header at slot 0 is genesis's own, checked like any other: only the
    // empty header stands for the zero root (v1.7.0-beta.6).
    changed("(update.finality_branch)", &|update| {
        update.finalized_header.beacon.slot = GENESIS_SLOT;
    });
    changed("(update.finality_branch)", &|update| {
        update.finalized_header = gloas::LightClientHeader::empty();
    });
    changed("(update.finalized_header)", &|update| {
        update.finalized_header.execution_block_hash = Root::ZERO;
    });
    changed("(update.finality_branch)", &|update| {
        update.finality_branch[3] = Root::ZERO;
    });
    changed("(update.finality_branch)", &|update| {
        update.finalized_header.beacon.proposer_index += 1;
    });
    changed("SyncCommittee.empty()", &|update| {
        update.next_sync_committee_branch = zero_branch();
    });
    changed("(update.next_sync_committee_branch)", &|update| {
        update.next_sync_committee = committee(0);
    });
    changed("(update.next_sync_committee_branch)", &|update| {
        update.next_sync_committee_branch[10] = Root::ZERO;
    });

    // Signed by one seat fewer than it claims, over another chain, and not at
    // all the committee's signature.
    let signature = "signature verification failed";
    changed(signature, &|update| {
        update
            .sync_aggregate
            .sync_committee_bits
            .set(0, false)
            .unwrap();
    });
    reject(
        &store,
        signature,
        current_slot,
        Root::repeat_byte(1),
        &|_| {},
    );
    changed(signature, &|update| {
        update.sync_aggregate.sync_committee_signature = Default::default();
    });

    // Once the next committee is known, an update has to agree with it, cannot
    // be two periods ahead, and is worth nothing unless it is newer.
    let mut synced = store.clone();
    process_light_client_update(&mut synced, &valid, current_slot, Root::ZERO, &chain.config)
        .unwrap();
    reject(
        &synced,
        "store.next_sync_committee",
        u64::MAX,
        Root::ZERO,
        &|update| update.next_sync_committee = committee(0),
    );
    reject(
        &synced,
        "update_signature_period",
        u64::MAX,
        Root::ZERO,
        &|update| update.signature_slot += 2 * period,
    );
    synced.finalized_header = valid.attested_header();
    reject(
        &synced,
        "update_attested_slot > store.finalized_header",
        u64::MAX,
        Root::ZERO,
        &|_| {},
    );

    // An update of an older schema is brought forward first, or not taken.
    let old = Chain::full(ForkName::Fulu).update(None);
    let err = validate_light_client_update(&store, &old, u64::MAX, Root::ZERO, &chain.config)
        .unwrap_err();
    assert!(err.to_string().contains("schema"), "{err}");

    validate_light_client_update(&store, &valid, current_slot, Root::ZERO, &chain.config).unwrap();
}

#[test]
fn a_bootstrap_is_refused_unless_it_is_the_trusted_blocks() {
    for fork in FORKS {
        let chain = Chain::full(fork);
        let (block, state) = &chain.trusted;
        let trusted_root = block.message_hash_tree_root();
        let bootstrap = create_light_client_bootstrap(state, block).unwrap();
        let initialize =
            |root, bootstrap| initialize_light_client_store(root, bootstrap, &chain.config);
        assert!(initialize(trusted_root, &bootstrap).is_ok(), "{fork}");
        assert!(initialize(Root::ZERO, &bootstrap).is_err(), "{fork}");

        let other_committee = LightClientBootstrap::new(
            bootstrap.header(),
            committee(SIGNERS),
            bootstrap.current_sync_committee_branch().to_vec(),
        )
        .unwrap();
        assert!(
            initialize(trusted_root, &other_committee).is_err(),
            "{fork}"
        );
        // The next committee is proven by the same state, at another index.
        let proofs = LightClientStateProofs::new(state).unwrap();
        let next_committee = LightClientBootstrap::new(
            bootstrap.header(),
            committee(SIGNERS),
            proofs.next_sync_committee_branch,
        )
        .unwrap();
        assert!(initialize(trusted_root, &next_committee).is_err(), "{fork}");
    }
}

/// Data only moves forward, and forks sharing a schema are interchangeable.
#[test]
fn upgrades_do_not_go_back_to_an_older_schema() {
    let store = Chain::full(ForkName::Electra).store();
    let config = config_on(ForkName::Electra);
    let fulu = upgrade_light_client_store(store.clone(), ForkName::Fulu, &config).unwrap();
    assert_eq!(fulu.finalized_header.fork_name(), ForkName::Fulu);
    assert_eq!(fulu.schema(), store.schema());
    // Fulu's data serves an electra client as it is.
    assert_eq!(
        upgrade_light_client_store(fulu.clone(), ForkName::Electra, &config).unwrap(),
        fulu
    );
    assert!(upgrade_light_client_store(store.clone(), ForkName::Deneb, &config).is_err());
    let gloas = upgrade_light_client_store(store, ForkName::Gloas, &config).unwrap();
    assert_eq!(gloas.schema(), ForkName::Gloas);
    assert!(upgrade_light_client_store(gloas, ForkName::Fulu, &config).is_err());
}

/// An empty header stands for nothing rather than for a block at slot 0, so it
/// stays empty, where genesis's own header does not.
#[test]
fn an_empty_header_stays_empty_in_every_schema() {
    let config = config_on(ForkName::Altair);
    let empty = LightClientHeader::Altair(altair::LightClientHeader::empty());
    for later in FORKS {
        let upgraded = upgrade_light_client_data(empty.clone(), later, &config).unwrap();
        assert!(upgraded.is_empty(), "{later}");
    }
}

/// The update rankings `soundness/ethlib_vectors.txt` pins with EthLib's
/// `isBetterUpdate` answer, under this process's preset: the ranking answers
/// each the same. A vector gives what the ranking reads of each update
/// ([`RankedFacts`]), so the comparison starts there, not at the update. The
/// file has to hold vectors for both presets; this run checks its own
/// preset's, and a run under the other preset (`preset-minimal`) the rest.
#[test]
fn update_ranking_matches_the_pinned_ethlib_vectors() {
    use crate::beacon::ethlib_vectors::{Vector, vectors};

    let facts = |vector: &Vector, side: &str| {
        let fields: Vec<&str> = vector.get(side).split('/').collect();
        let [participants, sync, finality, attested, finalized, signature] = fields[..] else {
            panic!("line {}: `{side}` is not six fields", vector.line);
        };
        let number = |text: &str| text.parse::<u64>().expect("a u64");
        RankedFacts {
            participants: number(participants),
            committee_size: preset::sync_committee_size() as u64,
            has_next_sync_committee: sync == "true",
            has_finality: finality == "true",
            attested_slot: number(attested),
            finalized_slot: number(finalized),
            signature_slot: number(signature),
        }
    };
    let preset = preset::Preset::active().name();
    let all = vectors("update_ranking");
    for name in ["mainnet", "minimal"] {
        assert!(
            all.iter().any(|vector| vector.get("preset") == name),
            "no {name} vector"
        );
    }
    let mut checked = 0;
    for vector in all {
        if vector.get("preset") != preset {
            continue;
        }
        let (new, old) = (facts(&vector, "new"), facts(&vector, "old"));
        assert_eq!(
            is_better(&new, &old),
            vector.bool("better"),
            "line {}: {new:?} against {old:?}",
            vector.line
        );
        checked += 1;
    }
    assert!(checked > 0, "no {preset} vector");
}

/// The generalized indices `soundness/ethlib_vectors.txt` pins with EthLib's
/// (`finalizedRootGindex` and its two siblings, for each light client fork,
/// and the execution branch's constants): this crate uses the same. Every
/// light client fork and every constant has exactly one vector.
#[test]
fn gindices_match_the_pinned_ethlib_vectors() {
    use crate::beacon::ethlib_vectors::{GINDEX_NAMES, LIGHT_CLIENT_FORKS, vectors};

    let mut forks: Vec<&str> = vectors("state_gindices")
        .iter()
        .map(|vector| vector.get("fork"))
        .collect();
    forks.sort_unstable();
    let mut expected = LIGHT_CLIENT_FORKS.to_vec();
    expected.sort_unstable();
    assert_eq!(
        forks, expected,
        "one state_gindices vector per light client fork"
    );
    let mut names: Vec<&str> = vectors("gindex_constant")
        .iter()
        .map(|vector| vector.get("name"))
        .collect();
    names.sort_unstable();
    let mut expected = GINDEX_NAMES.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected, "one gindex_constant vector per constant");
    for vector in vectors("state_gindices") {
        let fork = ForkName::parse(vector.get("fork")).expect("a fork name");
        let gindices = StateGindices::of(fork);
        assert_eq!(
            (
                gindices.finalized_root,
                gindices.current_sync_committee,
                gindices.next_sync_committee
            ),
            (
                vector.u64("finalized_root"),
                vector.u64("current_sync_committee"),
                vector.u64("next_sync_committee")
            ),
            "line {}: {fork}",
            vector.line
        );
    }
    for vector in vectors("gindex_constant") {
        let value = match vector.get("name") {
            "EXECUTION_PAYLOAD_GINDEX" => EXECUTION_PAYLOAD_GINDEX,
            "EXECUTION_BLOCK_HASH_GINDEX" => EXECUTION_BLOCK_HASH_GINDEX,
            "EXECUTION_BLOCK_HASH_GINDEX_DENEB" => EXECUTION_BLOCK_HASH_GINDEX_DENEB,
            "EXECUTION_BLOCK_HASH_GINDEX_GLOAS" => EXECUTION_BLOCK_HASH_GINDEX_GLOAS,
            other => panic!("line {}: no constant {other}", vector.line),
        };
        assert_eq!(value, vector.u64("value"), "line {}", vector.line);
    }
}
