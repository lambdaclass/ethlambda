//! The `execution_optimistic` flag a Beacon API response carries.
//!
//! The rule lives on [`Store`] (`ethlambda_storage`'s `execution_optimistic`
//! module), since the chain actor's event stream answers the same question
//! and cannot depend on this crate. These are its names here, and the tests
//! below pin it against the API's own fixtures.

use ethlambda_storage::Store;
use ethlambda_types::beacon::signing::compute_epoch_at_slot;
use ethlambda_types::beacon::{fork::ForkName, fork_choice::PayloadStatus};
use ethlambda_types::primitives::H256;

/// Whether the payload of the block at `root` is not yet vouched for by the
/// execution layer: an envelope response's flag. See
/// [`Store::is_beacon_payload_optimistic`].
pub(crate) fn envelope_is_optimistic(store: &Store, root: H256) -> bool {
    store.is_beacon_payload_optimistic(root)
}

/// Whether the block at `root` rests on a payload that is not `VALID`: a
/// block, state or header response's flag. See
/// [`Store::is_beacon_block_optimistic`].
pub(crate) fn block_is_optimistic(store: &Store, root: H256) -> bool {
    store.is_beacon_block_optimistic(root)
}

/// Whether the fork-choice head node, the block at `root` of `fork` with the
/// payload status fork choice picked it with, rests on a payload that is not
/// `VALID`: `/eth/v1/node/syncing`'s `is_optimistic`, and one reason
/// `/eth/v1/node/health` answers degraded.
///
/// From gloas on a head is a node, not a block (gloas `optimistic-sync.md`,
/// "Modified `is_optimistic`"). Its FULL node references the block's own
/// payload alone ([`envelope_is_optimistic`]), which can still be `SYNCING` on
/// a `VALID` parent's, and once that payload is `VALID` the execution layer
/// has validated the chain through it, whatever verdict on the parent's has
/// yet to arrive. Its EMPTY node references the payload the block builds on
/// ([`block_is_optimistic`]). Before gloas a block's payload is its own, which
/// [`block_is_optimistic`] already reads. A `payload_status` of `None` (fork
/// choice recorded none for this head) is not FULL.
pub(crate) fn head_node_is_optimistic(
    store: &Store,
    root: H256,
    fork: ForkName,
    payload_status: Option<PayloadStatus>,
) -> bool {
    if fork >= ForkName::Gloas && payload_status == Some(PayloadStatus::Full) {
        envelope_is_optimistic(store, root)
    } else {
        block_is_optimistic(store, root)
    }
}

/// Whether the fork-choice head rests on a payload the execution client has
/// not validated: the Beacon API's "optimistically tracking head", which
/// `/eth/v1/node/syncing` reports and every validator duty is refused or
/// flagged on.
///
/// The head, not any root in the optimistic set. An unvalidated block on a
/// branch fork choice did not pick says nothing about what this node would
/// have a validator sign, and reporting it would have a validator client stand
/// down while every answer it could get is sound. `false` for a store with no
/// head block yet. See [`head_at_is_optimistic`].
///
/// A head that cannot be read vouches for nothing, so it counts as one.
pub(crate) fn head_is_optimistic(store: &Store) -> bool {
    let Ok(head) = store.try_beacon_head() else {
        return true;
    };
    head.is_some_and(|(slot, root)| head_at_is_optimistic(store, slot, root))
}

/// [`head_is_optimistic`] for a head the caller already read, the block at
/// `root` and `slot`, so a duty computed from that head is flagged, or
/// refused, for that head and not one fork choice moved to since.
///
/// From gloas on the head is the node fork choice picked, the block with the
/// payload status it recorded for `root` ([`Store::payload_status_of_head`]),
/// and a FULL head reads the block's own payload alone
/// ([`head_node_is_optimistic`]). A status recorded for a later head is not
/// this one's, so it reads as none, not FULL.
pub(crate) fn head_at_is_optimistic(store: &Store, slot: u64, root: H256) -> bool {
    let fork = store.config().fork_at_epoch(compute_epoch_at_slot(slot));
    let payload_status = store.payload_status_of_head(root);
    head_node_is_optimistic(store, root, fork, payload_status)
}

#[cfg(test)]
mod tests {
    use ethlambda_storage::ForkCheckpoints;
    use ethlambda_types::{beacon::fork_choice::PayloadStatusEnum, checkpoint::Checkpoint};

    use super::*;
    use crate::test_utils::{beacon_fixture, gloas_beacon_block, gloas_fixture};
    use ethlambda_storage::beacon_api_index::ExecutionVerdict;

    /// Finalizes `root` under a checkpoint stored at `checkpoint_slot` (a
    /// beacon checkpoint's stored slot is its epoch's start, which may be
    /// above the block's own), then prunes as the chain actor's finality
    /// sweep does.
    ///
    /// The head moves to `root` with it: a finalized block is on the head's
    /// branch, and that is what puts it and its ancestors in the canonical
    /// index.
    fn finalize(store: &mut Store, root: H256, checkpoint_slot: u64) {
        let finalized = Checkpoint {
            root,
            slot: checkpoint_slot,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(root, None, Some(finalized)))
            .expect("move finality");
        store.prune_beacon_optimistic_roots(checkpoint_slot, root);
        store.prune_beacon_block_payload_statuses(checkpoint_slot, root);
    }

    #[test]
    fn a_pre_gloas_block_reads_the_optimistic_set() {
        let mut fixture = beacon_fixture(64);
        let root = fixture.head_root;
        assert!(!block_is_optimistic(&fixture.store, root));

        fixture
            .store
            .insert_beacon_optimistic_root(root, fixture.head_slot);
        assert!(block_is_optimistic(&fixture.store, root));
    }

    #[test]
    fn a_gloas_block_is_optimistic_iff_the_payload_it_builds_on_is_not_valid() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, _) = fixture.g2;
        let (g3, _) = fixture.g3;

        // g1 builds on its pre-gloas parent, which is not optimistic.
        assert!(!block_is_optimistic(&fixture.store, g1));
        // g2 builds on g1's payload, which has no verdict yet.
        assert!(block_is_optimistic(&fixture.store, g2));
        // g3 skipped g2's payload, so it too rests on g1's.
        assert!(block_is_optimistic(&fixture.store, g3));

        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        assert!(!block_is_optimistic(&fixture.store, g2));
        assert!(!block_is_optimistic(&fixture.store, g3));

        // g1's own payload being doubtful does not make g1 optimistic.
        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Syncing);
        assert!(!block_is_optimistic(&fixture.store, g1));
        assert!(block_is_optimistic(&fixture.store, g2));
    }

    #[test]
    fn a_full_gloas_head_reads_only_its_own_payload() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        let store = &mut fixture.store;
        store.insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        store.insert_beacon_block_payload_status(g2, g2_slot, PayloadStatusEnum::Syncing);
        let head =
            |store: &Store, status| head_node_is_optimistic(store, g2, ForkName::Gloas, status);

        // g2 rests on g1's VALID payload, and its own is SYNCING.
        assert!(!head(store, None));
        assert!(!head(store, Some(PayloadStatus::Empty)));
        assert!(head(store, Some(PayloadStatus::Full)));
        // The fork gates the FULL reading: before gloas a block's payload is
        // its own, which the block's flag already reads.
        assert!(!head_node_is_optimistic(
            store,
            g2,
            ForkName::Fulu,
            Some(PayloadStatus::Full)
        ));

        store.insert_beacon_block_payload_status(g2, g2_slot, PayloadStatusEnum::Valid);
        assert!(!head(store, Some(PayloadStatus::Full)));

        // A verdict on the payload g2 builds on that lags behind g2's own
        // leaves the EMPTY node optimistic, not the FULL one: g2's VALID
        // payload already vouches for the chain through it.
        store.insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Syncing);
        assert!(!head(store, Some(PayloadStatus::Full)));
        assert!(head(store, Some(PayloadStatus::Empty)));
        assert!(head(store, None));
    }

    #[test]
    fn a_gloas_block_on_an_optimistic_pre_gloas_parent_is_optimistic() {
        let mut fixture = gloas_fixture();
        let head = fixture.head_root;
        fixture.store.insert_beacon_optimistic_root(head, 65);
        assert!(block_is_optimistic(&fixture.store, fixture.g1.0));
    }

    #[test]
    fn a_block_the_store_cannot_produce_is_optimistic() {
        let fixture = gloas_fixture();
        let unknown = H256::from([0xee; 32]);
        assert!(block_is_optimistic(&fixture.store, unknown));
        assert!(envelope_is_optimistic(&fixture.store, unknown));
    }

    #[test]
    fn a_gloas_anchor_with_an_unknown_parent_is_not_optimistic() {
        let mut fixture = gloas_fixture();
        let block = crate::test_utils::gloas_beacon_block(
            500,
            H256::from([0xab; 32]),
            H256::ZERO,
            H256::ZERO,
        );
        let root = block.message_hash_tree_root();
        fixture
            .store
            .insert_signed_block(root, block)
            .expect("insert");

        assert!(!block_is_optimistic(&fixture.store, root));
    }

    /// The finalized block reads the payload it builds on, which is below it,
    /// where finality prunes verdicts. Dropping that one reported every
    /// finalized gloas block as optimistic (#981).
    #[test]
    fn a_finalized_gloas_block_keeps_its_flag_when_finality_prunes() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        let (g3, _) = fixture.g3;
        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        assert!(!block_is_optimistic(&fixture.store, g2));

        finalize(&mut fixture.store, g2, g2_slot);

        assert_eq!(fixture.store.beacon_finalized_payload_base(), Some(g1));
        assert!(!block_is_optimistic(&fixture.store, g2));
        // g3 skipped g2's payload, so it rests on the same one.
        assert!(!block_is_optimistic(&fixture.store, g3));
    }

    /// The kept verdict is read, not assumed: a finalized block on a payload
    /// the execution client has not vouched for is optimistic until it does.
    #[test]
    fn a_finalized_gloas_block_on_an_unvalidated_payload_is_optimistic() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Syncing);

        finalize(&mut fixture.store, g2, g2_slot);
        assert!(block_is_optimistic(&fixture.store, g2));

        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        assert!(!block_is_optimistic(&fixture.store, g2));
    }

    /// A skipped epoch boundary leaves the finalized block below its
    /// checkpoint's slot, and its own verdict is what a child on its FULL
    /// branch reads.
    #[test]
    fn a_finalized_block_below_its_checkpoint_slot_keeps_its_own_verdict() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        for (root, slot) in [(g1, g1_slot), (g2, g2_slot)] {
            fixture
                .store
                .insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Valid);
        }
        // g2's payload hash in the fixture is `[2; 32]`.
        let child = gloas_beacon_block(g2_slot + 2, g2, H256::from([2; 32]), H256::from([4; 32]));
        let child_root = child.message_hash_tree_root();
        fixture
            .store
            .insert_signed_block(child_root, child)
            .expect("insert");
        assert!(!block_is_optimistic(&fixture.store, child_root));

        finalize(&mut fixture.store, g2, g2_slot + 1);

        assert!(!block_is_optimistic(&fixture.store, child_root));
    }

    /// A block the finalized one descends from answers with that block's
    /// flag, whatever its own records say: validated with the finalized
    /// block, since a payload's ancestors are valid with it, and optimistic
    /// while the finalized block is, the cautious reading. A block from
    /// before bellatrix below it carries no execution payload, so it never
    /// takes an optimistic flag.
    #[test]
    fn a_block_below_the_finalized_one_answers_with_its_flag() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        let phase0 = fixture.head_root;
        let below = [g1, phase0];
        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Syncing);
        // On their own, both rest on a validated pre-gloas payload.
        for root in below {
            assert!(!block_is_optimistic(&fixture.store, root));
        }

        finalize(&mut fixture.store, g2, g2_slot);
        assert!(block_is_optimistic(&fixture.store, g1));
        assert!(!block_is_optimistic(&fixture.store, phase0));

        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        for root in below {
            assert!(!block_is_optimistic(&fixture.store, root));
        }
    }

    /// A block of a fork that lost stays stored below finality and can be
    /// asked for by root. The finalized chain's verdict is not its own: it
    /// rests on a payload of its own fork, which nothing vouched for.
    #[test]
    fn a_block_of_a_losing_fork_below_finality_does_not_take_the_finalized_flag() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        let (g3, g3_slot) = fixture.g3;
        for (root, slot) in [(g1, g1_slot), (g2, g2_slot)] {
            fixture
                .store
                .insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Valid);
        }
        // A fork off the pre-gloas head, beside g1 and g2: `s2` builds on
        // `s1`'s payload, which has no verdict.
        let hash = |n: u8| H256::from([n; 32]);
        let s1 = gloas_beacon_block(g1_slot, fixture.head_root, hash(0), hash(7));
        let s1_root = s1.message_hash_tree_root();
        let s2 = gloas_beacon_block(g2_slot, s1_root, hash(7), hash(8));
        let s2_root = s2.message_hash_tree_root();
        for (root, block) in [(s1_root, s1), (s2_root, s2)] {
            fixture
                .store
                .insert_signed_block(root, block)
                .expect("insert");
        }
        assert!(block_is_optimistic(&fixture.store, s2_root));

        finalize(&mut fixture.store, g3, g3_slot);

        // The finalized block and its ancestors are validated...
        for root in [g3, g2, g1] {
            assert!(!block_is_optimistic(&fixture.store, root));
        }
        // ...and the fork beside them is as unvalidated as it was.
        assert!(block_is_optimistic(&fixture.store, s2_root));
    }

    /// An import moves the finalized checkpoint before the head is
    /// recomputed. Until it is, the canonical index still names the old
    /// head's branch, which the finalized block is not on, so a block of that
    /// branch must not pass for one of its ancestors: not for its flag, and
    /// not as finalized, one root at a time or a list of them at once.
    #[test]
    fn a_block_of_the_old_heads_branch_does_not_take_the_finalized_flag() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, g2_slot) = fixture.g2;
        let (g3, g3_slot) = fixture.g3;
        // The head is on g1..g3, whose payloads nothing vouched for.
        fixture
            .store
            .update_checkpoints(ForkCheckpoints::new(g3, None, None))
            .expect("move the head");
        // A validated fork beside it, off the pre-gloas block.
        let hash = |n: u8| H256::from([n; 32]);
        let mut fork = Vec::new();
        let mut parent = (fixture.head_root, hash(0));
        for (slot, block_hash) in [(g1_slot, hash(7)), (g2_slot, hash(8)), (g3_slot, hash(9))] {
            let block = gloas_beacon_block(slot, parent.0, parent.1, block_hash);
            let root = block.message_hash_tree_root();
            fixture
                .store
                .insert_signed_block(root, block)
                .expect("insert");
            fixture
                .store
                .insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Valid);
            fork.push(root);
            parent = (root, block_hash);
        }
        let [s1, s2, s3] = fork[..] else {
            unreachable!("three blocks were built")
        };
        assert!(block_is_optimistic(&fixture.store, g2));

        // Finality moves to the fork's tip with the head left where it was,
        // then finality's sweep prunes.
        let finalized = Checkpoint {
            root: s3,
            slot: g3_slot,
        };
        fixture
            .store
            .update_checkpoints(ForkCheckpoints::new(g3, None, Some(finalized)))
            .expect("move finality");
        fixture.store.prune_beacon_optimistic_roots(g3_slot, s3);
        fixture
            .store
            .prune_beacon_block_payload_statuses(g3_slot, s3);

        assert!(!block_is_optimistic(&fixture.store, s3));
        // The index still names g2 at its slot, and it is not below s3: it
        // rests on g1's payload, as unvalidated as before.
        assert!(block_is_optimistic(&fixture.store, g2));
        // Nor is it finalized, whatever the index names at its slot: s3 does
        // not descend from it. s3 and its ancestors are, though the index
        // names none of them yet.
        let finality = |store: &Store| {
            let asked = [
                (g2, g2_slot),
                (g1, g1_slot),
                (s3, g3_slot),
                (s2, g2_slot),
                (s1, g1_slot),
            ];
            let one_at_a_time: Vec<bool> = asked
                .iter()
                .map(|(root, slot)| store.is_beacon_block_finalized(root, *slot).unwrap())
                .collect();
            let statuses = store.beacon_block_statuses(&asked).unwrap();
            let at_once: Vec<bool> = statuses.iter().map(|status| status.finalized).collect();
            assert_eq!(one_at_a_time, at_once);
            let canonical: Vec<bool> = statuses.iter().map(|status| status.canonical).collect();
            (at_once, canonical)
        };
        let (finalized, canonical) = finality(&fixture.store);
        assert_eq!(finalized, [false, false, true, true, true]);
        assert_eq!(canonical, [true, true, false, false, false]);

        // The head follows, and the index names the finalized branch.
        fixture
            .store
            .update_checkpoints(ForkCheckpoints::new(s3, None, None))
            .expect("move the head");
        for root in [s3, s2, s1] {
            assert!(!block_is_optimistic(&fixture.store, root));
        }
        assert!(block_is_optimistic(&fixture.store, g2));
        let (finalized, canonical) = finality(&fixture.store);
        assert_eq!(finalized, [false, false, true, true, true]);
        assert_eq!(canonical, [false, false, true, true, true]);
    }

    /// The same rule before gloas, where the finalized block's flag is its
    /// place in the optimistic set. The fixture's phase0 blocks below it
    /// carry no execution payload, so they never take that flag.
    #[test]
    fn a_block_below_an_optimistic_pre_gloas_finalized_block_is_optimistic() {
        let mut fixture = beacon_fixture(64);
        let below = fulu_block(fixture.head_slot + 1, fixture.head_root, 0);
        let below_root = below.message_hash_tree_root();
        let slot = fixture.head_slot + 2;
        let head = fulu_block(slot, below_root, 0);
        let head_root = head.message_hash_tree_root();
        for (root, block) in [(below_root, below), (head_root, head)] {
            fixture
                .store
                .insert_signed_block(root, block)
                .expect("insert");
        }
        fixture.store.insert_beacon_optimistic_root(head_root, slot);
        assert!(!block_is_optimistic(&fixture.store, below_root));

        finalize(&mut fixture.store, head_root, slot);
        assert!(block_is_optimistic(&fixture.store, below_root));
        for phase0 in [fixture.anchor_root, fixture.head_root] {
            assert!(!block_is_optimistic(&fixture.store, phase0));
        }
        // A pre-gloas finalized block's payload is its own, which every walk
        // a `VALID` answer starts reaches: nothing below it to validate by
        // name.
        assert_eq!(fixture.store.beacon_finalized_execution_base(), None);

        // Validated as the chain actor does it: out of the set, and recorded
        // `VALID`, which is what answers at the finalized slot.
        fixture.store.remove_beacon_optimistic_root(head_root);
        fixture
            .store
            .record_execution_verdict(head_root, ExecutionVerdict::Valid);
        assert!(!block_is_optimistic(&fixture.store, below_root));
    }

    #[test]
    fn judging_a_block_records_nothing_in_the_store() {
        let fixture = gloas_fixture();
        let (g2, _) = fixture.g2;
        // Drop whatever import recorded, so the helper has to derive.
        let before = fixture.store.payload_link(&g2);
        block_is_optimistic(&fixture.store, g2);
        assert_eq!(fixture.store.payload_link(&g2), before);
    }

    /// A fulu block at `slot` on `parent`, its proposer set so siblings
    /// differ.
    fn fulu_block(
        slot: u64,
        parent: H256,
        proposer_index: u64,
    ) -> ethlambda_types::beacon::containers::SignedBeaconBlock {
        use ethlambda_types::beacon::containers::{SignedBeaconBlock, electra};
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index,
                parent_root: parent,
                state_root: H256::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// The gloas verdict outlives the scratch map's finality prune: a block
    /// built on a payload once judged `VALID` stays not optimistic.
    #[test]
    fn a_valid_gloas_verdict_survives_the_scratch_prune() {
        let mut fixture = gloas_fixture();
        let (g1, g1_slot) = fixture.g1;
        let (g2, _) = fixture.g2;
        fixture
            .store
            .insert_beacon_block_payload_status(g1, g1_slot, PayloadStatusEnum::Valid);
        fixture
            .store
            .prune_beacon_block_payload_statuses(u64::MAX, H256::ZERO);
        assert!(!fixture.store.has_beacon_block_payload_status(g1));
        assert!(!block_is_optimistic(&fixture.store, g2));
        assert!(!envelope_is_optimistic(&fixture.store, g1));
    }

    /// Below finality, with no verdict on record, a block on the finalized
    /// chain is not optimistic and one on a branch that lost is; a verdict on
    /// record decides either way, and outlives the optimistic set's prune.
    #[test]
    fn below_finality_the_finalized_chain_and_the_record_decide() {
        let fixture = beacon_fixture(64);
        let mut store = fixture.store;
        let canonical = fulu_block(fixture.head_slot + 1, fixture.head_root, 0);
        let canonical_root = canonical.message_hash_tree_root();
        let losing = fulu_block(fixture.head_slot + 1, fixture.head_root, 1);
        let losing_root = losing.message_hash_tree_root();
        store
            .insert_signed_block(canonical_root, canonical)
            .unwrap();
        store.insert_signed_block(losing_root, losing).unwrap();
        crate::test_utils::finalize_at(&mut store, canonical_root, canonical_root, 96);

        assert!(!block_is_optimistic(&store, canonical_root));
        assert!(block_is_optimistic(&store, losing_root));

        store.record_execution_verdict(losing_root, ExecutionVerdict::Valid);
        assert!(!block_is_optimistic(&store, losing_root));

        // Imported optimistically, then pruned below finality without an
        // answer: still optimistic, from the record.
        store.record_execution_verdict(losing_root, ExecutionVerdict::Invalid);
        store.insert_beacon_optimistic_root(canonical_root, fixture.head_slot + 1);
        assert!(block_is_optimistic(&store, canonical_root));
        store.prune_beacon_optimistic_roots(u64::MAX, H256::ZERO);
        assert!(!store.is_beacon_optimistic(canonical_root));
        assert!(block_is_optimistic(&store, canonical_root));
        assert!(block_is_optimistic(&store, losing_root));
    }

    /// Imported while the execution client answered `SYNCING`, then pruned
    /// with finality before its answer came: a later `VALID` for a
    /// descendant still clears the ancestors' records, so historical
    /// responses, and a restarted node, report them validated.
    #[tokio::test]
    async fn a_valid_descendant_clears_ancestors_pruned_below_finality() {
        use axum::http::Request;
        use ethlambda_storage::{ForkCheckpoints, StorageBackend, backend::InMemoryBackend};
        use ethlambda_types::{
            beacon::{config::Config, containers::BeaconState},
            checkpoint::Checkpoint,
        };
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        let backend: std::sync::Arc<dyn StorageBackend> =
            std::sync::Arc::new(InMemoryBackend::default());
        let anchor_block = crate::test_utils::phase0_beacon_block(64, H256::ZERO);
        let anchor = anchor_block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            std::sync::Arc::clone(&backend),
            1_606_824_023,
            Config::mainnet(),
            anchor,
            Checkpoint {
                root: anchor,
                slot: 64,
            },
            64,
        );
        store.insert_signed_block(anchor, anchor_block).unwrap();
        store.index_beacon_anchor(anchor).unwrap();
        store
            .insert_state(
                anchor,
                BeaconState::Phase0(crate::test_utils::phase0_beacon_state(64, H256::ZERO)),
            )
            .unwrap();

        // Two blocks imported on `SYNCING`, then a third.
        let mut parent = anchor;
        let mut roots = Vec::new();
        for slot in 65..=67 {
            let block = fulu_block(slot, parent, 0);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            roots.push(root);
            parent = root;
        }
        let (b1, b2, b3) = (roots[0], roots[1], roots[2]);
        store.insert_beacon_optimistic_root(b1, 65);
        store.insert_beacon_optimistic_root(b2, 66);
        store
            .update_checkpoints(ForkCheckpoints::new(
                b3,
                None,
                Some(Checkpoint { root: b2, slot: 66 }),
            ))
            .unwrap();
        // Finality prunes the scratch set and the live index below it.
        store.prune_beacon_optimistic_roots(66, H256::ZERO);
        store.delete_live_chain_entries(&[(65, b1)]);
        assert!(!store.is_beacon_optimistic(b1));
        assert!(block_is_optimistic(&store, b1), "the record still says so");

        ethlambda_state_transition::beacon::fork_choice::mark_validated(&mut store, b3);
        for root in [b1, b2, b3] {
            assert!(!block_is_optimistic(&store, root), "{root}");
        }

        let header_flag = |store: Store, root: H256| async move {
            let app = crate::build_beacon_api_router(store, "ethlambda/test", "peer".into());
            let response = app
                .oneshot(
                    Request::get(format!("/eth/v1/beacon/headers/0x{root:x}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            json["execution_optimistic"].clone()
        };
        assert_eq!(header_flag(store.clone(), b1).await, false);

        // A restart reads the records back, with no scratch at all.
        drop(store);
        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("a populated directory");
        for root in [b1, b2] {
            assert!(!block_is_optimistic(&reopened, root), "{root}");
        }
        assert_eq!(header_flag(reopened, b1).await, false);
    }

    /// Above finality the scratch is authoritative: a fulu block with no
    /// record anywhere is not optimistic, exactly as before the record
    /// existed.
    #[test]
    fn above_finality_a_block_with_no_record_reads_the_scratch() {
        let fixture = beacon_fixture(64);
        let mut store = fixture.store;
        let block = fulu_block(fixture.head_slot + 1, fixture.head_root, 0);
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        assert_eq!(store.api_execution_verdict(&root).unwrap(), None);
        assert!(!block_is_optimistic(&store, root));
    }
}
