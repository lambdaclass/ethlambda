//! A hand-built heze chain, for the tests that follow one: an anchor, and
//! signed blocks with their payload envelopes on top of it.
//!
//! These chains came first, while the specification shipped no vectors for
//! today's heze (they arrived with v1.7.0-beta.6, and run in
//! `tests/beacon_spec`), and they still test what no vector does: the gossip
//! rules, fork choice and the chain actor against blocks built here, carrying
//! PQ registration requests.
//! Every signature is real, every block's state root is its post-state's,
//! and every envelope is the one its block's bid commits to, block hash
//! included, so what is built here passes the same checks a peer's would.
//!
//! Nothing here goes through block production: a block is put together field
//! by field and run through [`stf::heze::process_block_and_verify`], so a test
//! built on this does not depend on the code it would otherwise be checking.

use crate::beacon::block_production::{advance_to_slot, empty_sync_aggregate};
use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::bellatrix::{ExtraData, LogsBloom};
use crate::beacon::containers::{
    AttestationData, BeaconBlockHeader, BeaconState, Checkpoint, Fork, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, gloas, heze,
};
use crate::beacon::execution_block_hash::compute_execution_block_hash;
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    get_beacon_proposer_index, get_current_epoch, get_domain, get_randao_mix,
};
use crate::beacon::helpers::altair::get_next_sync_committee;
use crate::beacon::helpers::fulu::initialize_proposer_lookahead;
use crate::beacon::helpers::misc::compute_signing_root;
use crate::beacon::helpers::test_state::{sign_for, with_signing_validators_at};
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsSignature, Bytes32, ExecutionAddress, ExecutionBlockHash, HashTreeRoot as _, Root, Uint256,
    ValidatorIndex,
};
use crate::beacon::stf::bellatrix::compute_timestamp_at_slot;
use crate::beacon::stf::block::BlockProcessingOptions;
use crate::beacon::stf::{self, OwnedBlockCaches};
use crate::beacon::{bls, containers};

/// How many validators the anchor state has.
pub const VALIDATORS: usize = 64;

/// The validator whose credentials let it register post-quantum material:
/// compounding, paying [`registrant_address`].
pub const REGISTRANT: ValidatorIndex = 4;

/// The execution head the anchor state names: no payload was revealed on top
/// of it, so the anchor's own payload is EMPTY and its first child builds on
/// this hash.
pub const EXECUTION_HEAD: ExecutionBlockHash = ExecutionBlockHash::repeat_byte(0x10);

const GAS_LIMIT: u64 = 30_000_000;

/// A network on which heze is the fork from genesis: every fork through heze
/// is scheduled at epoch 0, as a devnet schedules them, so the earlier forks'
/// epochs answer the way code that reads them directly expects.
pub fn config() -> Config {
    ForkName::ALL
        .into_iter()
        .fold(Config::mainnet(), |config, fork| {
            config.with_fork_epoch(fork, 0)
        })
}

/// The address [`REGISTRANT`]'s withdrawal credentials pay.
pub fn registrant_address() -> ExecutionAddress {
    ExecutionAddress::repeat_byte(0x44)
}

/// A registration request [`REGISTRANT`] may make on `state`'s chain, with
/// `key` as the key half of its material.
pub fn registration_request(state: &BeaconState, key: u8) -> heze::ValidatorPqRegistrationRequest {
    let mut pq_data = [0x5a; 80];
    pq_data[..heze::PQ_PUBKEY_LENGTH].fill(key);
    heze::ValidatorPqRegistrationRequest {
        source_address: registrant_address(),
        validator_pubkey: state
            .validator(REGISTRANT)
            .expect("the registrant is in the registry")
            .pubkey,
        pq_data,
        sweep_threshold: 0,
    }
}

/// The block a store is anchored at, and its post-state.
pub struct Anchor {
    pub state: BeaconState,
    pub block: SignedBeaconBlock,
    pub root: Root,
}

/// A heze anchor: a state with real keys, a real proposer lookahead and sync
/// committee, and the block it is the post-state of.
pub fn anchor() -> Anchor {
    let mut state = with_signing_validators_at(ForkName::Heze, VALIDATORS);
    let lookahead = initialize_proposer_lookahead(&state).expect("a proposer lookahead");
    let sync_committee = get_next_sync_committee(&state).expect("a sync committee");
    {
        let validator = state
            .validator_mut(REGISTRANT)
            .expect("the registrant is in the registry");
        validator.withdrawal_credentials = Bytes32::ZERO;
        validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        validator.withdrawal_credentials.0[12..].copy_from_slice(&registrant_address().0);
    }
    let body = heze::BeaconBlockBody::empty();
    let BeaconState::Heze(inner) = &mut state else {
        unreachable!("built as heze")
    };
    let slot = inner.slot;
    // The versions a state on `config`'s chain carries: heze from genesis.
    // Gossip derives a signing domain from the schedule and the state
    // transition from the state, and on a real chain the two agree.
    let version = config().fork_version(ForkName::Heze);
    inner.fork = Fork {
        previous_version: version,
        current_version: version,
        epoch: constants::GENESIS_EPOCH,
    };
    inner.proposer_lookahead = lookahead.try_into().expect("a full lookahead");
    inner.current_sync_committee = sync_committee.clone();
    inner.next_sync_committee = sync_committee;
    inner.latest_block_header = BeaconBlockHeader {
        slot,
        proposer_index: 0,
        parent_root: Root::ZERO,
        state_root: Root::ZERO,
        body_root: body.hash_tree_root(),
    };
    inner.latest_block_hash = EXECUTION_HEAD;
    // A bid whose payload was never revealed: its hash is not the execution
    // head, which is what makes the anchor's payload EMPTY.
    inner.latest_execution_payload_bid = gloas::ExecutionPayloadBid {
        parent_block_hash: EXECUTION_HEAD,
        block_hash: ExecutionBlockHash::repeat_byte(0x11),
        gas_limit: GAS_LIMIT,
        slot,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        execution_requests_root: heze::ExecutionRequests::default().hash_tree_root(),
        ..Default::default()
    };
    state.apply_pending_mutations();

    let message = heze::BeaconBlock {
        slot,
        proposer_index: 0,
        parent_root: Root::ZERO,
        state_root: state.hash_tree_root(),
        body,
    };
    let root = message.hash_tree_root();
    let block = SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
        message,
        signature: BlsSignature::default(),
    });
    Anchor { state, block, root }
}

/// Which of its parent's two nodes a block builds on.
#[derive(Clone, Copy)]
pub enum Parent<'a> {
    /// The parent's payload was not revealed, or is not built on.
    Empty,
    /// The parent's payload, whose envelope carried these requests.
    Full(&'a heze::ExecutionRequests),
}

/// A block, its post-state, and the envelope that reveals its payload.
pub struct Link {
    pub block: SignedBeaconBlock,
    pub root: Root,
    pub post: BeaconState,
    pub envelope: SignedExecutionPayloadEnvelope,
}

impl Link {
    /// The requests this block's payload carries, as its child names them.
    pub fn requests(&self) -> &heze::ExecutionRequests {
        &self
            .envelope
            .as_heze()
            .expect("built as heze")
            .message
            .execution_requests
    }
}

/// A double vote by `validator`, signed under `state`'s domain for its current
/// epoch: an attester slashing a block on `state` may carry as far as the
/// state transition goes.
pub fn double_vote(state: &BeaconState, validator: ValidatorIndex) -> gloas::AttesterSlashing {
    let epoch = get_current_epoch(state);
    let domain = get_domain(state, constants::DOMAIN_BEACON_ATTESTER, Some(epoch));
    let vote = |head: u8| {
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
        gloas::IndexedAttestation {
            attesting_indices: vec![validator].try_into().expect("one index"),
            data,
            signature: sign_for(
                validator as usize,
                compute_signing_root(data.hash_tree_root(), domain),
            ),
        }
    };
    gloas::AttesterSlashing {
        attestation_1: vote(1),
        attestation_2: vote(2),
    }
}

/// A self-built block one slot after `parent_post`'s, on the parent node
/// `parent` names, whose own payload carries `requests`.
///
/// Panics when the block is not valid: the caller picked a `parent` that does
/// not match `parent_post`.
pub fn build_on(
    parent_post: &BeaconState,
    parent: Parent<'_>,
    requests: heze::ExecutionRequests,
) -> Link {
    build_on_slashing(parent_post, parent, requests, None)
}

/// [`build_on`], with the block's body carrying a [`double_vote`] by `slashed`
/// when there is one. The state transition takes such a block; EIP-8560 is what
/// refuses it.
pub fn build_on_slashing(
    parent_post: &BeaconState,
    parent: Parent<'_>,
    requests: heze::ExecutionRequests,
    slashed: Option<ValidatorIndex>,
) -> Link {
    let config = config();
    let slot = parent_post.slot() + 1;
    let state = advance_to_slot(parent_post, slot, &config).expect("the slot advances");
    let family = state.gloas_family().expect("a heze state");
    let (parent_block_hash, parent_execution_requests) = match parent {
        Parent::Empty => (
            *family.latest_block_hash,
            heze::ExecutionRequests::default(),
        ),
        Parent::Full(requests) => (
            family.latest_execution_payload_bid.block_hash,
            requests.clone(),
        ),
    };
    let proposer = get_beacon_proposer_index(&state).expect("a proposer");
    let parent_root = state.latest_block_header().hash_tree_root();
    let prev_randao = get_randao_mix(&state, get_current_epoch(&state));
    let randao_domain = get_domain(&state, constants::DOMAIN_RANDAO, None);
    let randao_reveal = sign_for(
        proposer as usize,
        compute_signing_root(get_current_epoch(&state).hash_tree_root(), randao_domain),
    );

    let attester_slashings: gloas::AttesterSlashings = slashed
        .map(|validator| double_vote(&state, validator))
        .into_iter()
        .collect::<Vec<_>>()
        .try_into()
        .expect("at most one slashing");

    // The block for a payload with `block_hash`, and its post-state.
    let assemble = |block_hash: ExecutionBlockHash| {
        let mut body = heze::BeaconBlockBody::empty();
        body.randao_reveal = randao_reveal;
        body.sync_aggregate = empty_sync_aggregate();
        body.parent_execution_requests = parent_execution_requests.clone();
        body.attester_slashings = attester_slashings.clone();
        body.signed_execution_payload_bid = gloas::SignedExecutionPayloadBid {
            message: gloas::ExecutionPayloadBid {
                parent_block_hash,
                parent_block_root: parent_root,
                block_hash,
                prev_randao,
                gas_limit: GAS_LIMIT,
                builder_index: constants::BUILDER_INDEX_SELF_BUILD,
                slot,
                execution_requests_root: requests.hash_tree_root(),
                ..Default::default()
            },
            signature: BlsSignature(bls::G2_POINT_AT_INFINITY),
        };
        let mut block = heze::BeaconBlock {
            slot,
            proposer_index: proposer,
            parent_root,
            state_root: Root::ZERO,
            body,
        };
        let mut post = state.clone();
        stf::heze::process_block_and_verify(
            &mut post,
            &block,
            &config,
            OwnedBlockCaches::default().caches(),
            BlockProcessingOptions::default(),
        )
        .expect("the block is valid");
        post.apply_pending_mutations();
        block.state_root = post.hash_tree_root();
        (block, post)
    };

    // The payload's hash covers what the post-state expects of it (the
    // execution head it builds on, the withdrawals), and the bid in the block
    // names the hash. Neither of those two depends on the hash, so a first
    // pass with a placeholder says what the payload must carry.
    let (_, draft) = assemble(ExecutionBlockHash::ZERO);
    let draft_family = draft.gloas_family().expect("a heze state");
    let mut payload = gloas::ExecutionPayload {
        parent_hash: *draft_family.latest_block_hash,
        fee_recipient: Default::default(),
        state_root: Bytes32::repeat_byte(1),
        receipts_root: Bytes32::repeat_byte(2),
        logs_bloom: LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM])
            .expect("a bloom of the right length"),
        prev_randao,
        block_number: slot,
        gas_limit: GAS_LIMIT,
        gas_used: 0,
        timestamp: compute_timestamp_at_slot(&draft, slot, &config),
        extra_data: ExtraData::default(),
        base_fee_per_gas: Uint256::from_u128(7),
        block_hash: ExecutionBlockHash::ZERO,
        transactions: Default::default(),
        withdrawals: draft_family.payload_expected_withdrawals.clone(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        block_access_list: Default::default(),
        slot_number: slot,
    };
    payload.block_hash = compute_execution_block_hash(
        &payload,
        parent_root,
        &stf::heze::get_execution_requests_list(&requests),
    );
    let (block, post) = assemble(payload.block_hash);

    let root = block.hash_tree_root();
    let proposer_domain = get_domain(&state, constants::DOMAIN_BEACON_PROPOSER, None);
    let block = SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
        signature: sign_for(
            proposer as usize,
            compute_signing_root(root, proposer_domain),
        ),
        message: block,
    });

    // A self-built payload's envelope is signed by the proposer.
    let message = heze::ExecutionPayloadEnvelope {
        payload,
        execution_requests: requests,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        beacon_block_root: root,
        parent_beacon_block_root: parent_root,
    };
    let builder_domain = get_domain(&post, constants::DOMAIN_BEACON_BUILDER, None);
    let envelope =
        containers::SignedExecutionPayloadEnvelope::Heze(heze::SignedExecutionPayloadEnvelope {
            signature: sign_for(
                proposer as usize,
                compute_signing_root(message.hash_tree_root(), builder_domain),
            ),
            message,
        });
    Link {
        block,
        root,
        post,
        envelope,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_storage::backend::InMemoryBackend;

    use super::*;
    use crate::beacon::fork_choice::{
        self, DataAvailability, PayloadStatus, PayloadValidity, Store,
    };
    use crate::beacon::gossip::test_support::{seen_blocks, seen_envelopes, slot_start_ms};
    use crate::beacon::gossip::{self, IgnoreReason, Outcome, RejectReason};
    use crate::beacon::helpers::accessors::CommitteeCache;
    use crate::beacon::stf::ExecutionEngine;

    /// A store anchored at [`anchor`], its clock at the start of `slot`.
    fn store_at(anchor: Anchor, slot: u64) -> Store {
        let config = config();
        let genesis_time = anchor.state.genesis_time();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store =
            fork_choice::get_forkchoice_store(backend, anchor.state, anchor.block, &config)
                .expect("an anchor store");
        fork_choice::on_tick(
            &mut store,
            genesis_time + slot * config.seconds_per_slot,
            &config,
        );
        store
    }

    fn import(store: &mut Store, block: &SignedBeaconBlock) -> crate::beacon::error::Result<()> {
        fork_choice::on_block(
            store,
            block.clone(),
            &config(),
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
    }

    fn reveal(
        store: &mut Store,
        envelope: &SignedExecutionPayloadEnvelope,
    ) -> crate::beacon::error::Result<()> {
        fork_choice::on_execution_payload_envelope(
            store,
            envelope,
            &config(),
            &[],
            &ExecutionEngine::valid(),
        )
    }

    fn registrations(state: &BeaconState) -> Vec<ValidatorIndex> {
        let BeaconState::Heze(inner) = state else {
            panic!("a heze state");
        };
        inner
            .validator_pq_registrations
            .iter()
            .map(|registration| registration.validator_index)
            .collect()
    }

    /// The whole path a heze chain takes through fork choice: a block on the
    /// anchor's empty node, its envelope (heze's container, carrying a
    /// registration request), and a child on the full node, whose state
    /// transition is where the request takes effect.
    #[test]
    fn a_heze_chain_imports_blocks_and_envelopes_and_applies_the_parents_requests() {
        let anchor = anchor();
        let anchor_slot = anchor.state.slot();
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(registration_request(&anchor.state, 0xa4));
        let first = build_on(&anchor.state, Parent::Empty, requests);
        let child = build_on(
            &first.post,
            Parent::Full(first.requests()),
            Default::default(),
        );
        let mut store = store_at(anchor, anchor_slot + 2);

        import(&mut store, &first.block).expect("the first heze block imports");
        assert!(!fork_choice::is_payload_verified(&store, first.root));

        reveal(&mut store, &first.envelope).expect("its envelope verifies");
        assert!(fork_choice::is_payload_verified(&store, first.root));
        // Stored as heze's container, and read back as it.
        let stored = store
            .get_execution_payload_envelope(&first.root)
            .unwrap()
            .expect("the envelope is stored");
        assert_eq!(stored.fork(), ForkName::Heze);
        assert_eq!(stored, first.envelope);

        // The request is in the payload, so the block that revealed nothing
        // yet has no registration; the child that builds on the payload does.
        assert!(registrations(&first.post).is_empty());
        import(&mut store, &child.block).expect("the child on the full node imports");
        let post = store
            .get_state(&child.root)
            .unwrap()
            .expect("its post-state");
        assert_eq!(registrations(&post), [REGISTRANT]);
        assert!(fork_choice::is_parent_node_full(&store, &child.block).unwrap());
        let head = fork_choice::get_head_node(&store, &config()).unwrap();
        assert_eq!(head.root, child.root);
        assert_ne!(head.payload_status, PayloadStatus::Pending);
    }

    /// A child may also skip its parent's payload, and then the parent's
    /// requests never run.
    #[test]
    fn a_child_on_the_empty_node_leaves_the_parents_requests_unapplied() {
        let anchor = anchor();
        let anchor_slot = anchor.state.slot();
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(registration_request(&anchor.state, 0xa4));
        let first = build_on(&anchor.state, Parent::Empty, requests);
        let child = build_on(&first.post, Parent::Empty, Default::default());
        let mut store = store_at(anchor, anchor_slot + 2);

        import(&mut store, &first.block).unwrap();
        import(&mut store, &child.block).expect("a child on the empty node needs no envelope");
        assert!(!fork_choice::is_parent_node_full(&store, &child.block).unwrap());
        assert!(registrations(&child.post).is_empty());
    }

    /// The envelope of a heze block is heze's container: the same message as
    /// gloas's container does not hash to what the bid committed to, and is
    /// refused by fork choice and rejected on gossip.
    #[test]
    fn a_heze_blocks_envelope_cannot_be_gloas_container() {
        let anchor = anchor();
        let anchor_slot = anchor.state.slot();
        let first = build_on(&anchor.state, Parent::Empty, Default::default());
        let mut store = store_at(anchor, anchor_slot + 1);
        import(&mut store, &first.block).unwrap();

        let heze = first.envelope.as_heze().unwrap();
        let as_gloas =
            SignedExecutionPayloadEnvelope::Gloas(gloas::SignedExecutionPayloadEnvelope {
                message: gloas::ExecutionPayloadEnvelope {
                    payload: heze.message.payload.clone(),
                    execution_requests: heze.message.execution_requests.to_gloas().unwrap(),
                    builder_index: heze.message.builder_index,
                    beacon_block_root: heze.message.beacon_block_root,
                    parent_beacon_block_root: heze.message.parent_beacon_block_root,
                },
                signature: heze.signature,
            });

        assert!(reveal(&mut store, &as_gloas).is_err());
        assert!(!fork_choice::is_payload_verified(&store, first.root));
        assert_eq!(
            gossip::envelope::validate(&seen_envelopes(), &store, &as_gloas),
            Outcome::Reject(RejectReason::ExecutionRequestsRootMismatch)
        );
    }

    /// Block production, given the payload a hand-built block reveals, puts
    /// together that same block and envelope: two constructions that share
    /// no code (this module builds field by field, production from the
    /// state's fork) agree on a block on the empty node and on its child on
    /// the full one.
    #[test]
    fn block_production_assembles_the_blocks_this_chain_builds_by_hand() {
        use crate::beacon::gloas_block_production::{
            GloasBlockInputs, ProposalRequests, assemble_gloas_block, gloas_payload_inputs,
        };
        use crate::beacon::helpers::accessors::PubkeyIndexCache;

        let anchor = anchor();
        let config = config();
        let mut requests = ProposalRequests::default();
        requests
            .validator_pq_registrations
            .push(registration_request(&anchor.state, 0xa4));
        let first = build_on(&anchor.state, Parent::Empty, requests);
        let child = build_on(
            &first.post,
            Parent::Full(first.requests()),
            Default::default(),
        );

        let cases = [
            (&anchor.state, false, ProposalRequests::default(), &first),
            (&first.post, true, first.requests().clone(), &child),
        ];
        for (parent_post, build_on_full, parent_requests, expected) in cases {
            let slot = parent_post.slot() + 1;
            let state = advance_to_slot(parent_post, slot, &config).unwrap();
            let SignedBeaconBlock::Heze(expected_block) = &expected.block else {
                panic!("built as heze");
            };
            let expected_envelope = &expected.envelope.as_heze().unwrap().message;

            // What production asks the execution client for is what the
            // hand-built payload carries.
            let pubkey_indices = PubkeyIndexCache::default();
            let inputs = gloas_payload_inputs(
                &state,
                build_on_full,
                &parent_requests,
                &config,
                &pubkey_indices,
            )
            .unwrap();
            let payload = &expected_envelope.payload;
            assert_eq!(inputs.head_block_hash, payload.parent_hash);
            assert_eq!(inputs.prev_randao, payload.prev_randao);
            assert_eq!(inputs.timestamp, payload.timestamp);
            assert_eq!(inputs.slot_number, payload.slot_number);
            assert_eq!(
                inputs.withdrawals,
                payload.withdrawals.iter().cloned().collect::<Vec<_>>()
            );

            let produced = assemble_gloas_block(
                &state,
                GloasBlockInputs {
                    randao_reveal: expected_block.message.body.randao_reveal,
                    graffiti: Bytes32::ZERO,
                    attestations: Vec::new(),
                    operations: Default::default(),
                    payload_attestations: Vec::new(),
                    parent_execution_requests: parent_requests,
                    execution_payload: payload.clone(),
                    blob_kzg_commitments: Vec::new(),
                    execution_requests: expected_envelope.execution_requests.clone(),
                    sync_aggregate: empty_sync_aggregate(),
                },
                &config,
                &pubkey_indices,
                BlockProcessingOptions::default(),
            )
            .expect("production builds the heze block");
            assert_eq!(produced.block.fork(), ForkName::Heze);
            assert_eq!(produced.block.as_heze(), Some(&expected_block.message));
            assert_eq!(
                produced.envelope,
                containers::ExecutionPayloadEnvelope::Heze(expected_envelope.clone())
            );
        }
    }

    /// Gossip accepts a heze block and its envelope: gloas's rules, read
    /// through the accessors both forks answer.
    #[test]
    fn gossip_accepts_a_heze_block_and_its_envelope() {
        let anchor = anchor();
        let anchor_slot = anchor.state.slot();
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(registration_request(&anchor.state, 0xa4));
        let first = build_on(&anchor.state, Parent::Empty, requests);
        let mut store = store_at(anchor, anchor_slot + 1);
        let now_ms = slot_start_ms(&store, anchor_slot + 1);

        assert_eq!(
            gossip::block::cheap_checks(&seen_blocks(), &store, &first.block, now_ms),
            Ok(())
        );
        assert_eq!(
            gossip::block::stateful_checks(&store, &first.block, first.root),
            Outcome::Accept
        );

        import(&mut store, &first.block).unwrap();
        assert_eq!(
            gossip::envelope::validate(&seen_envelopes(), &store, &first.envelope),
            Outcome::Accept
        );
    }

    /// Heze keeps gloas's EIP-8560 rules: a heze block carrying an attester
    /// slashing, valid in every other way, is rejected on gossip, refused by
    /// the publish route's checks and by fork choice, and leaves nothing
    /// behind. The same block without the slashing passes all three, and with
    /// enforcement off the very block that was refused imports.
    #[test]
    fn eip_8560_refuses_a_heze_block_carrying_an_attester_slashing() {
        let anchor = anchor();
        let slot = anchor.state.slot() + 1;
        let anchor_state = anchor.state.clone();
        let build =
            |slashed| build_on_slashing(&anchor_state, Parent::Empty, Default::default(), slashed);
        let (plain, slashing) = (build(None), build(Some(5)));
        assert!(!plain.block.has_attester_slashings());
        assert!(slashing.block.has_attester_slashings());
        assert!(slashing.post.validator(5).unwrap().slashed);
        let mut store = store_at(anchor, slot);
        let now_ms = slot_start_ms(&store, slot);
        assert!(store.enforce_eip_8560(), "on by default");
        let cheap = |store: &Store, link: &Link| {
            gossip::block::cheap_checks(&seen_blocks(), store, &link.block, now_ms)
        };
        let publish = |store: &Store, link: &Link| {
            gossip::block::publication_checks(store, &link.block, &anchor_state)
        };
        let refused = Err(Outcome::Reject(RejectReason::AttesterSlashingsDisabled));

        assert_eq!(cheap(&store, &plain), Ok(()));
        assert_eq!(publish(&store, &plain), Ok(()));
        assert_eq!(cheap(&store, &slashing), refused);
        assert_eq!(publish(&store, &slashing), refused);
        let err = import(&mut store, &slashing.block).expect_err("refused");
        assert!(format!("{err:?}").contains("EIP-8560"), "{err:?}");
        assert!(!store.has_state(&slashing.root).unwrap());
        assert!(!store.block_index().contains_key(&slashing.root));
        assert!(store.equivocating_indices().is_empty());

        store.set_enforce_eip_8560(false);
        assert_eq!(cheap(&store, &slashing), Ok(()));
        assert_eq!(publish(&store, &slashing), Ok(()));
        import(&mut store, &slashing.block).expect("imports with enforcement off");
        store.set_enforce_eip_8560(true);
        import(&mut store, &plain.block).expect("a block without one imports");
    }

    /// Heze's two request lists are bounded on gossip like gloas's, in a
    /// block's parent requests and in an envelope's own.
    #[test]
    fn gossip_bounds_the_registration_request_lists() {
        let anchor = anchor();
        let anchor_slot = anchor.state.slot();
        let first = build_on(&anchor.state, Parent::Empty, Default::default());
        let store = store_at(anchor, anchor_slot + 1);
        let now_ms = slot_start_ms(&store, anchor_slot + 1);
        let too_many = preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD as usize + 1;

        let SignedBeaconBlock::Heze(mut block) = first.block.clone() else {
            panic!("built as heze");
        };
        block
            .message
            .body
            .parent_execution_requests
            .builder_pq_registrations =
            libssz_types::ProgressiveList::from(vec![Default::default(); too_many]).into();
        assert_eq!(
            gossip::block::cheap_checks(
                &seen_blocks(),
                &store,
                &SignedBeaconBlock::Heze(block),
                now_ms
            ),
            Err(Outcome::Reject(RejectReason::OperationLimit))
        );

        let mut envelope = first.envelope.as_heze().unwrap().clone();
        envelope.message.execution_requests.builder_pq_registrations =
            libssz_types::ProgressiveList::from(vec![Default::default(); too_many]).into();
        assert_eq!(
            gossip::envelope::cheap_checks(&seen_envelopes(), &store, &envelope.into()),
            Err(Outcome::Reject(RejectReason::OperationLimit))
        );
        // Nothing here is this build's gap any more.
        assert_ne!(
            gossip::envelope::validate(&seen_envelopes(), &store, &first.envelope),
            Outcome::Ignore(IgnoreReason::UnsupportedFork)
        );
    }
}
