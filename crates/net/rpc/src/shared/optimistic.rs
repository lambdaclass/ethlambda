//! The `execution_optimistic` flag a Beacon API response carries.
//!
//! The rule lives on [`Store`] (`ethlambda_storage`'s `execution_optimistic`
//! module), since the chain actor's event stream answers the same question
//! and cannot depend on this crate. These are its names here, and the tests
//! below pin it against the API's own fixtures.

use ethlambda_storage::Store;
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

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;

    use super::*;
    use crate::test_utils::{beacon_fixture, gloas_fixture};
    use ethlambda_storage::beacon_api_index::ExecutionVerdict;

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
        fixture.store.prune_beacon_block_payload_statuses(u64::MAX);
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
