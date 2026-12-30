//! Light client merkle proofs, against a reference tree that hashes every node
//! of every path itself.
//!
//! The first byte, modulo three, picks the part:
//!
//! - A state. [`LightClientStateProofs`] of a fuzzed altair-to-gloas state: the
//!   branches proving both sync committees and the finalized root, and the root
//!   they prove against. Then an update that carries the last two, brought
//!   forward to every later fork.
//! - A header. [`block_to_light_client_header`] of a fuzzed block and the
//!   execution branch in it, then the header brought forward to every later
//!   fork ([`upgrade_light_client_data`]), gloas's included, where the branch
//!   proves an execution block hash and is padded with zero nodes in front.
//! - A bootstrap. [`create_light_client_bootstrap`] of a fuzzed state and the
//!   block it is the post-state of, brought forward to every later fork and
//!   taken by a light client store.
//!
//! The reference builds each container's tree from the roots of its fields,
//! merkleized here with a hash function of its own, and its root has to be the
//! one the SSZ library gives the container. Every branch has to be the
//! reference's, at the generalized index the reference gives the field, and
//! has to verify. Then the input changes one of them. A byte of a sibling or
//! of the leaf, a missing node and a padding node that is not zero are
//! refused, and more or fewer zeros in front, as another fork's schema holds
//! the same proof, are not. A bit of the generalized index can still name the
//! same node, so there the node's verifier only has to agree with the
//! reference's.

use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
use ethlambda_state_transition::beacon::light_client::{
    EXECUTION_BLOCK_HASH_GINDEX, EXECUTION_BLOCK_HASH_GINDEX_DENEB,
    EXECUTION_BLOCK_HASH_GINDEX_GLOAS, EXECUTION_PAYLOAD_GINDEX, GeneralizedIndex,
    LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader,
    LightClientOptimisticUpdate, LightClientStateProofs, LightClientUpdate, StateGindices,
    altair as light_client_altair, block_to_light_client_header, create_light_client_bootstrap,
    floorlog2, get_lc_execution_root, initialize_light_client_store, is_valid_light_client_header,
    is_valid_normalized_merkle_branch, upgrade_light_client_data,
};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{
    BeaconState, SignedBeaconBlock, altair, bellatrix, capella, deneb, electra, gloas, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature, HashTreeRoot as _, Root, U256};

use crate::input::Input;
use crate::{Outcome, every_fork_config};

/// The forks with light client data.
const FORKS: [ForkName; 7] = [
    ForkName::Altair,
    ForkName::Bellatrix,
    ForkName::Capella,
    ForkName::Deneb,
    ForkName::Electra,
    ForkName::Fulu,
    ForkName::Gloas,
];

pub fn fuzz_light_client_proofs(data: &[u8]) -> Outcome {
    crate::select_preset();
    let mut input = Input::new(data);
    match input.below(3) {
        0 => state_proofs(&mut input),
        1 => headers(&mut input),
        _ => bootstraps(&mut input),
    }
    Outcome::Deep
}

// ---------------------------------------------------------------------------
// The reference
// ---------------------------------------------------------------------------

/// `sha256` of two nodes, through a hash crate the node's merkleizer does not
/// use for its proofs.
fn hash_pair(left: &Root, right: &Root) -> Root {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(left.0);
    hasher.update(right.0);
    let digest: [u8; 32] = hasher.finalize().into();
    Root::from(digest)
}

fn fuzzed_root(input: &mut Input) -> Root {
    Root::from(input.array::<32>())
}

/// What one leaf is proven with: its generalized index, and the sibling of
/// every node on the way up from it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Proof {
    gindex: u64,
    branch: Vec<Root>,
}

impl Proof {
    /// The proof of a leaf inside the subtree this one proves the root of.
    fn below(mut self, leaf: Proof) -> Proof {
        let mut branch = leaf.branch;
        branch.append(&mut self.branch);
        Proof {
            gindex: concat_gindices(self.gindex, leaf.gindex),
            branch,
        }
    }
}

/// The index of the node at `inner` in the subtree at `outer`.
fn concat_gindices(outer: u64, inner: u64) -> u64 {
    let depth = 63 - inner.leading_zeros();
    (outer << depth) | (inner - (1 << depth))
}

/// The root of a perfect tree of `width` leaves, a power of two, padded with
/// zero, and the proof of leaf `index`.
fn perfect_tree(leaves: &[Root], width: usize, index: usize) -> (Root, Proof) {
    assert!(width.is_power_of_two() && leaves.len() <= width && index < width);
    let mut level = leaves.to_vec();
    level.resize(width, Root::ZERO);
    let mut branch = Vec::new();
    let mut position = index;
    while level.len() > 1 {
        branch.push(level[position ^ 1]);
        position /= 2;
        level = level
            .chunks_exact(2)
            .map(|pair| hash_pair(&pair[0], &pair[1]))
            .collect();
    }
    let proof = Proof {
        gindex: (width + index) as u64,
        branch,
    };
    (level[0], proof)
}

/// EIP-7495's progressive tree: a perfect subtree of `width` leaves on the
/// left, and on the right the same for every leaf after them, four times as
/// wide.
fn progressive_tree(leaves: &[Root], width: usize, index: usize) -> (Root, Proof) {
    if leaves.is_empty() {
        let proof = Proof {
            gindex: 1,
            branch: Vec::new(),
        };
        return (Root::ZERO, proof);
    }
    let (subtree, rest) = leaves.split_at(leaves.len().min(width));
    let in_subtree = index < width;
    let (subtree_root, subtree_proof) = perfect_tree(subtree, width, index % width);
    let (rest_root, rest_proof) = progressive_tree(rest, 4 * width, index.saturating_sub(width));
    let root = hash_pair(&subtree_root, &rest_root);
    let proof = if in_subtree {
        Proof {
            gindex: 2,
            branch: vec![rest_root],
        }
        .below(subtree_proof)
    } else {
        Proof {
            gindex: 3,
            branch: vec![subtree_root],
        }
        .below(rest_proof)
    };
    (root, proof)
}

/// A container's root and the proof of its field `index`, from the roots of
/// its fields. A progressive container (gloas's) mixes in which of them are
/// active, all of them being so.
fn container(fields: &[Root], is_progressive: bool, index: usize) -> (Root, Proof) {
    if !is_progressive {
        return perfect_tree(fields, fields.len().next_power_of_two(), index);
    }
    let (fields_root, proof) = progressive_tree(fields, 1, index);
    let mut active = Root::ZERO;
    for field in 0..fields.len() {
        active.0[field / 8] |= 1 << (field % 8);
    }
    let root = hash_pair(&fields_root, &active);
    let mixed_in = Proof {
        gindex: 2,
        branch: vec![active],
    };
    (root, mixed_in.below(proof))
}

/// The proof of the second of a container's two leaves, `first` being the
/// other.
fn second_leaf(first: Root) -> Proof {
    Proof {
        gindex: 3,
        branch: vec![first],
    }
}

/// The specification's `is_valid_normalized_merkle_branch` for a branch of
/// exactly `schema_depth` nodes, with every node a shallower index leaves
/// unused required to be zero.
fn verifies(leaf: Root, branch: &[Root], gindex: u64, schema_depth: usize, root: Root) -> bool {
    if gindex == 0 || branch.len() != schema_depth {
        return false;
    }
    let depth = (63 - gindex.leading_zeros()) as usize;
    let Some(padding) = branch.len().checked_sub(depth) else {
        return false;
    };
    if branch[..padding].iter().any(|node| *node != Root::ZERO) {
        return false;
    }
    let mut node = leaf;
    for (level, sibling) in branch[padding..].iter().enumerate() {
        let is_right_child = (gindex >> level) & 1 == 1;
        node = if is_right_child {
            hash_pair(sibling, &node)
        } else {
            hash_pair(&node, sibling)
        };
    }
    node == root
}

// ---------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------

/// Changes one of these proofs as the input picks and checks the node's
/// verifier against the reference. `padding` is how many of the branch's first
/// nodes are the zeros of a shallower proof.
fn check_changed(input: &mut Input, leaf: Root, proof: &Proof, padding: usize, root: Root) {
    let mut leaf = leaf;
    let mut branch = vec![Root::ZERO; padding];
    branch.extend_from_slice(&proof.branch);
    let mut gindex = proof.gindex;
    let mut schema_depth = branch.len();
    let nonzero = |input: &mut Input| 1 + input.below(255) as u8;

    // Whether the change must be refused, or `None` when the reference alone
    // says.
    let refused = match input.below(6) {
        0 => {
            let node = input.below(branch.len() as u64) as usize;
            let byte = input.below(32) as usize;
            branch[node].0[byte] ^= nonzero(input);
            Some(true)
        }
        1 => {
            let byte = input.below(32) as usize;
            leaf.0[byte] ^= nonzero(input);
            Some(true)
        }
        2 => {
            // The top bit too, which makes the index of another depth.
            let bit = input.below(branch.len() as u64 + 1);
            gindex ^= 1 << bit;
            None
        }
        3 => {
            let node = input.below(branch.len() as u64) as usize;
            branch.remove(node);
            let is_shorter = input.bool();
            schema_depth -= usize::from(is_shorter);
            // A padding node less is still the proof, of a shallower schema.
            Some(!(is_shorter && node < padding))
        }
        4 => {
            let extra = 1 + input.below(4) as usize;
            branch.splice(0..0, std::iter::repeat_n(Root::ZERO, extra));
            schema_depth += extra;
            Some(false)
        }
        _ => {
            let extra = 1 + input.below(4) as usize;
            branch.splice(0..0, std::iter::repeat_n(Root::ZERO, extra));
            schema_depth += extra;
            let node = input.below((padding + extra) as u64) as usize;
            branch[node].0[input.below(32) as usize] = nonzero(input);
            Some(true)
        }
    };
    let accepted = is_valid_normalized_merkle_branch(leaf, &branch, gindex, schema_depth, root);
    assert_eq!(
        accepted,
        verifies(leaf, &branch, gindex, schema_depth, root),
        "a changed proof at {gindex} in {schema_depth} nodes"
    );
    if let Some(refused) = refused {
        assert_eq!(accepted, !refused, "a changed proof at {gindex}");
    }
}

/// Checks that `branch` proves `leaf` at `proof.gindex` under `root`, padded
/// to `schema_depth` nodes, and that the node says so.
fn check_proof(what: &str, leaf: Root, branch: &[Root], proof: &Proof, root: Root) {
    let padding = branch.len() - proof.branch.len();
    assert!(
        branch[..padding].iter().all(|node| *node == Root::ZERO),
        "{what}: the padding is not zero"
    );
    assert_eq!(branch[padding..], proof.branch[..], "{what}: the branch");
    assert!(
        verifies(leaf, branch, proof.gindex, branch.len(), root),
        "{what}: the reference refuses its own branch"
    );
    assert!(
        is_valid_normalized_merkle_branch(leaf, branch, proof.gindex, branch.len(), root),
        "{what}: the node refuses a branch that proves it"
    );
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/// `latest_block_header`'s, `finalized_checkpoint`'s and the sync committees'
/// places among a state's fields, altair on.
const LATEST_BLOCK_HEADER: usize = 4;
const FINALIZED_CHECKPOINT: usize = 20;
const CURRENT_SYNC_COMMITTEE: usize = 22;
const NEXT_SYNC_COMMITTEE: usize = 23;

fn fuzzed_state(input: &mut Input, fork: ForkName, slot: u64) -> BeaconState {
    let mut state = with_validators_at(fork, 1 + input.below(8) as usize);
    *state.slot_mut() = slot;
    *state.genesis_validators_root_mut() = fuzzed_root(input);
    *state.finalized_checkpoint_mut() = shared::Checkpoint {
        epoch: input.u64(),
        root: fuzzed_root(input),
    };
    let (current, next) = state
        .sync_committees_mut()
        .expect("altair and later have sync committees");
    for committee in [current, next] {
        // A few seats: an all-zero committee is what an update carries for
        // "none", and a full one only costs more hashing.
        for _ in 0..input.below(4) {
            let seat = input.below(preset::sync_committee_size() as u64) as usize;
            committee.pubkeys[seat] = BlsPubkey(input.array());
        }
        committee.aggregate_pubkey = BlsPubkey(input.array());
    }
    state
}

/// The state as the specification has it: the root the node may keep in its
/// latest block header taken back out.
fn canonical(state: &BeaconState) -> BeaconState {
    let mut state = state.clone();
    if state.slot() == state.latest_block_header().slot {
        state.latest_block_header_mut().state_root = Root::ZERO;
    }
    state
}

fn state_proofs(input: &mut Input) {
    let fork = FORKS[input.below(FORKS.len() as u64) as usize];
    let slot = input.u64();
    let mut state = fuzzed_state(input, fork, slot);
    *state.latest_block_header_mut() = shared::BeaconBlockHeader {
        slot: if input.bool() { slot } else { input.u64() },
        proposer_index: input.u64(),
        parent_root: fuzzed_root(input),
        state_root: fuzzed_root(input),
        body_root: fuzzed_root(input),
    };
    state.apply_pending_mutations();

    let proofs = LightClientStateProofs::new(&state).expect("a state with sync committees");
    let canonical = canonical(&state);
    let fields = canonical.field_roots().expect("the fork has a field list");
    let field = |index| container(&fields, fork == ForkName::Gloas, index);
    let (root, _) = field(LATEST_BLOCK_HEADER);
    assert_eq!(root, canonical.hash_tree_root(), "{fork}: the field roots");
    assert_eq!(proofs.state_root, root, "{fork}: the state root");

    let (current, next) = canonical
        .sync_committees()
        .expect("altair and later have sync committees");
    let finalized = canonical.finalized_checkpoint();
    let mut epoch = Root::ZERO;
    epoch.0[..8].copy_from_slice(&finalized.epoch.to_le_bytes());
    assert_eq!(
        fields[FINALIZED_CHECKPOINT],
        hash_pair(&epoch, &finalized.root),
        "{fork}: the finalized checkpoint's root"
    );

    let gindices = StateGindices::of(fork);
    let proven: [ProvenLeaf<'_>; 3] = [
        (
            "current sync committee",
            current.hash_tree_root(),
            field(CURRENT_SYNC_COMMITTEE).1,
            &proofs.current_sync_committee_branch,
            gindices.current_sync_committee,
        ),
        (
            "next sync committee",
            next.hash_tree_root(),
            field(NEXT_SYNC_COMMITTEE).1,
            &proofs.next_sync_committee_branch,
            gindices.next_sync_committee,
        ),
        (
            "finalized root",
            finalized.root,
            field(FINALIZED_CHECKPOINT).1.below(second_leaf(epoch)),
            &proofs.finality_branch,
            gindices.finalized_root,
        ),
    ];
    for (what, leaf, proof, branch, gindex) in &proven {
        assert_eq!(proof.gindex, *gindex, "{fork}: {what}'s generalized index");
        check_proof(&format!("{fork}: {what}"), *leaf, branch, proof, root);
    }
    let (_, leaf, proof, _, _) = &proven[input.below(3) as usize];
    check_changed(input, *leaf, proof, 0, root);
    check_upgraded_updates(fork, &proofs, next, &proven[1], &proven[2]);
}

/// A leaf of a state, and the proof of it: what it is, its root, its proof,
/// the branch the node gave, and the index the node has for it.
type ProvenLeaf<'a> = (&'static str, Root, Proof, &'a Vec<Root>, GeneralizedIndex);

/// An update carrying the state's next sync committee and finalized root,
/// brought forward to every later fork: both branches go on proving the same
/// leaves, with zeros in front where the later state's are deeper, and the
/// finality and optimistic updates taken from it come out the same whether
/// they are brought forward or taken from the update that was.
fn check_upgraded_updates(
    fork: ForkName,
    proofs: &LightClientStateProofs,
    next_sync_committee: &altair::SyncCommittee,
    committee: &ProvenLeaf<'_>,
    finalized: &ProvenLeaf<'_>,
) {
    let config = every_fork_config();
    // From an altair slot, so no schema's header says anything of execution.
    let beacon = shared::BeaconBlockHeader {
        slot: fork_slot(ForkName::Altair),
        state_root: proofs.state_root,
        ..Default::default()
    };
    let header = LightClientHeader::Altair(light_client_altair::LightClientHeader { beacon });
    let attested_header = upgrade_light_client_data(header, fork, &config)
        .expect("a header is brought forward to any later fork");
    let finalized_header = attested_header.empty_like();
    let update = LightClientUpdate::new(
        attested_header,
        Some((
            next_sync_committee.clone(),
            proofs.next_sync_committee_branch.clone(),
        )),
        Some((finalized_header, proofs.finality_branch.clone())),
        altair::SyncAggregate::default(),
        fork_slot(ForkName::Altair) + 1,
    )
    .expect("every half is of the fork's schema");
    for later in later_forks(fork) {
        let upgraded = upgrade_light_client_data(update.clone(), later, &config)
            .expect("an update is brought forward to any later fork");
        let what = format!("a {fork} update in {later}'s schema");
        let gindices = StateGindices::of(later);
        for ((name, leaf, proof, _, _), branch, gindex) in [
            (
                committee,
                upgraded.next_sync_committee_branch(),
                gindices.next_sync_committee,
            ),
            (
                finalized,
                upgraded.finality_branch(),
                gindices.finalized_root,
            ),
        ] {
            let what = format!("{what}: the {name}");
            assert_eq!(
                branch.len(),
                floorlog2(gindex),
                "{what}: the branch's length"
            );
            check_proof(&what, *leaf, branch, proof, proofs.state_root);
        }
        let finality = LightClientFinalityUpdate::from(&update);
        assert_eq!(
            upgrade_light_client_data(finality, later, &config).expect("brought forward"),
            LightClientFinalityUpdate::from(&upgraded),
            "{what}: the finality update"
        );
        let optimistic = LightClientOptimisticUpdate::from(&update);
        assert_eq!(
            upgrade_light_client_data(optimistic, later, &config).expect("brought forward"),
            LightClientOptimisticUpdate::from(&upgraded),
            "{what}: the optimistic update"
        );
    }
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

/// The first slot of `fork` on [`every_fork_config`]'s chain.
fn fork_slot(fork: ForkName) -> u64 {
    let epoch = ForkName::ALL
        .iter()
        .position(|scheduled| *scheduled == fork)
        .expect("a beacon fork");
    epoch as u64 * preset::slots_per_epoch()
}

/// Sets every field of an execution payload that its header keeps as it is.
macro_rules! fuzz_payload {
    ($input:expr, $payload:expr) => {{
        $payload.parent_hash = fuzzed_root($input);
        $payload.state_root = fuzzed_root($input);
        $payload.receipts_root = fuzzed_root($input);
        $payload.logs_bloom[$input.below(256) as usize] = $input.u8();
        $payload.prev_randao = fuzzed_root($input);
        $payload.block_number = $input.u64();
        $payload.gas_limit = $input.u64();
        $payload.gas_used = $input.u64();
        $payload.timestamp = $input.u64();
        $payload.base_fee_per_gas = U256::from($input.u64());
        $payload.block_hash = fuzzed_root($input);
        let extra: Vec<u8> = (0..$input.below(33)).map(|_| $input.u8()).collect();
        $payload.extra_data = extra.try_into().expect("at most 32 bytes");
    }};
}

/// What a block's header proves of its execution payload.
enum Execution {
    /// Nothing: the fork has no payload in its light client header.
    Absent,
    /// The payload, from capella to fulu: its root, and the block hash in the
    /// payload header.
    Payload {
        root: Root,
        block_hash: Root,
        block_hash_in_header: Proof,
    },
    /// The block hash the bid builds on, in gloas.
    Bid { block_hash: Root },
}

/// A block of `fork` at `slot` with a fuzzed body, what its light client
/// header proves of its execution, and the proof of that in the body.
fn fuzzed_block(
    input: &mut Input,
    fork: ForkName,
    slot: u64,
    parent_root: Root,
) -> (SignedBeaconBlock, Execution, Option<Proof>) {
    let graffiti = fuzzed_root(input);
    let proposer_index = input.u64();
    macro_rules! signed {
        ($variant:ident, $container:ident, $body:expr) => {
            SignedBeaconBlock::$variant($container::SignedBeaconBlock {
                message: $container::BeaconBlock {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root: Root::ZERO,
                    body: $body,
                },
                signature: BlsSignature(input.array()),
            })
        };
    }
    // Capella's payload header has fifteen fields and deneb's, which electra
    // and fulu keep, seventeen, so its tree is a level deeper.
    macro_rules! with_payload {
        ($container:ident, $payload_header:ty) => {{
            let mut body = $container::BeaconBlockBody::empty();
            body.graffiti = graffiti;
            fuzz_payload!(input, body.execution_payload);
            let payload_root = body.execution_payload.hash_tree_root();
            let header = <$payload_header>::from(&body.execution_payload);
            let header_fields = header.field_roots();
            let (header_root, block_hash_in_header) = container(&header_fields, false, 12);
            assert_eq!(
                header_root, payload_root,
                "{fork}: the payload header's root"
            );
            assert_eq!(
                header.hash_tree_root(),
                payload_root,
                "{fork}: the payload header"
            );
            let block_hash = body.execution_payload.block_hash;
            let (body_root, proof) = container(&body.field_roots(payload_root), false, 9);
            assert_eq!(
                body_root,
                body.hash_tree_root(),
                "{fork}: the body's field roots"
            );
            let execution = Execution::Payload {
                root: payload_root,
                block_hash,
                block_hash_in_header,
            };
            (body, execution, Some(proof))
        }};
    }
    match fork {
        ForkName::Altair => {
            let body = altair::BeaconBlockBody {
                graffiti,
                ..Default::default()
            };
            (signed!(Altair, altair, body), Execution::Absent, None)
        }
        ForkName::Bellatrix => {
            let mut body = bellatrix::BeaconBlockBody::empty();
            body.graffiti = graffiti;
            fuzz_payload!(input, body.execution_payload);
            (signed!(Bellatrix, bellatrix, body), Execution::Absent, None)
        }
        ForkName::Capella => {
            let (body, execution, proof) = with_payload!(capella, capella::ExecutionPayloadHeader);
            (signed!(Capella, capella, body), execution, proof)
        }
        ForkName::Deneb => {
            let (body, execution, proof) = with_payload!(deneb, deneb::ExecutionPayloadHeader);
            (signed!(Deneb, deneb, body), execution, proof)
        }
        ForkName::Electra => {
            let (body, execution, proof) = with_payload!(electra, deneb::ExecutionPayloadHeader);
            (signed!(Electra, electra, body), execution, proof)
        }
        ForkName::Fulu => {
            let (body, execution, proof) = with_payload!(electra, deneb::ExecutionPayloadHeader);
            (signed!(Fulu, electra, body), execution, proof)
        }
        ForkName::Gloas => {
            let mut body = gloas::BeaconBlockBody::empty();
            body.graffiti = graffiti;
            let bid = &mut body.signed_execution_payload_bid;
            bid.message.parent_block_hash = fuzzed_root(input);
            bid.message.parent_block_root = parent_root;
            bid.message.block_hash = fuzzed_root(input);
            bid.message.prev_randao = fuzzed_root(input);
            bid.message.gas_limit = input.u64();
            bid.message.builder_index = input.u64();
            bid.message.slot = slot;
            bid.message.value = input.u64();
            bid.signature = BlsSignature(input.array());
            let bid = &body.signed_execution_payload_bid;

            let (bid_root, parent_block_hash) = container(&bid.message.field_roots(), true, 0);
            assert_eq!(
                bid_root,
                bid.message.hash_tree_root(),
                "gloas: the bid's field roots"
            );
            let signature_root = bid.signature.hash_tree_root();
            let signed_bid_root = hash_pair(&bid_root, &signature_root);
            assert_eq!(
                signed_bid_root,
                bid.hash_tree_root(),
                "gloas: the signed bid"
            );
            let (body_root, signed_bid) = container(&body.field_roots(signed_bid_root), true, 10);
            assert_eq!(
                body_root,
                body.hash_tree_root(),
                "gloas: the body's field roots"
            );
            let message = Proof {
                gindex: 2,
                branch: vec![signature_root],
            };
            let proof = signed_bid.below(message.below(parent_block_hash));
            let execution = Execution::Bid {
                block_hash: bid.message.parent_block_hash,
            };
            (signed!(Gloas, gloas, body), execution, Some(proof))
        }
        // Heze's body has inactive positions, which this harness's container
        // reference does not model: heze is not among [`FORKS`].
        ForkName::Heze => unreachable!("the harness draws no heze block"),
        ForkName::Phase0 | ForkName::Pq | ForkName::Lean => {
            unreachable!("{fork} has no light client data")
        }
    }
}

/// What a light client header of a block from `fork`'s epoch is checked
/// against, in every schema it can be brought forward to.
struct HeaderReference {
    body_root: Root,
    execution: Execution,
    /// The proof of what the block's own schema says about execution.
    proof: Option<Proof>,
}

impl HeaderReference {
    /// What gloas's schema proves: the execution block hash, and its proof in
    /// the block's body, of no execution in a block from before capella.
    fn block_hash(&self) -> (Root, Option<Proof>) {
        match (&self.execution, &self.proof) {
            (Execution::Absent, _) => (Root::ZERO, None),
            (
                Execution::Payload {
                    block_hash,
                    block_hash_in_header,
                    ..
                },
                Some(proof),
            ) => (
                *block_hash,
                Some(proof.clone().below(block_hash_in_header.clone())),
            ),
            (Execution::Bid { block_hash }, proof) => (*block_hash, proof.clone()),
            (Execution::Payload { .. }, None) => unreachable!("a payload has a proof"),
        }
    }

    /// Checks `header`, of any schema a header of the block's fork can be in.
    fn check(&self, fork: ForkName, header: &LightClientHeader, config: &Config) {
        let schema = header.fork_name();
        let what = format!("a {fork} block's {schema} header");
        assert_eq!(header.beacon().body_root, self.body_root, "{what}");
        assert!(
            is_valid_light_client_header(header, config),
            "{what} is refused"
        );
        let execution_root = match (&self.execution, schema) {
            (Execution::Absent, _) => Root::ZERO,
            (Execution::Bid { block_hash }, _) => *block_hash,
            (Execution::Payload { root, .. }, _) => *root,
        };
        assert_eq!(
            get_lc_execution_root(header, config),
            execution_root,
            "{what}: the execution root"
        );
        match header {
            LightClientHeader::Altair(_) | LightClientHeader::Bellatrix(_) => {}
            LightClientHeader::Capella(header) => {
                self.check_payload_branch(&what, &header.execution_branch);
            }
            LightClientHeader::Deneb(header)
            | LightClientHeader::Electra(header)
            | LightClientHeader::Fulu(header) => {
                self.check_payload_branch(&what, &header.execution_branch);
            }
            LightClientHeader::Gloas(header) | LightClientHeader::Heze(header) => {
                let (block_hash, proof) = self.block_hash();
                assert_eq!(header.execution_block_hash, block_hash, "{what}");
                let branch: &[Root] = &header.execution_branch;
                let Some(proof) = proof else {
                    assert!(
                        branch.iter().all(|node| *node == Root::ZERO),
                        "{what}: a branch for no execution"
                    );
                    return;
                };
                let gindex = match &self.execution {
                    Execution::Bid { .. } => EXECUTION_BLOCK_HASH_GINDEX_GLOAS,
                    _ if fork == ForkName::Capella => EXECUTION_BLOCK_HASH_GINDEX,
                    _ => EXECUTION_BLOCK_HASH_GINDEX_DENEB,
                };
                assert_eq!(proof.gindex, gindex, "{what}: the generalized index");
                assert_eq!(
                    branch.len(),
                    floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS),
                    "{what}: the branch's length"
                );
                check_proof(&what, block_hash, branch, &proof, self.body_root);
            }
        }
    }

    fn check_payload_branch(&self, what: &str, branch: &[Root]) {
        match (&self.execution, &self.proof) {
            (Execution::Payload { root, .. }, Some(proof)) => {
                assert_eq!(proof.gindex, EXECUTION_PAYLOAD_GINDEX, "{what}");
                check_proof(what, *root, branch, proof, self.body_root);
            }
            _ => assert!(
                branch.iter().all(|node| *node == Root::ZERO),
                "{what}: a branch for no payload"
            ),
        }
    }
}

/// Every fork from `fork` on, the ones its data can be brought forward to.
fn later_forks(fork: ForkName) -> impl Iterator<Item = ForkName> {
    FORKS.into_iter().filter(move |later| *later >= fork)
}

fn headers(input: &mut Input) {
    let config = every_fork_config();
    let fork = FORKS[input.below(FORKS.len() as u64) as usize];
    let slot = fork_slot(fork) + input.below(preset::slots_per_epoch());
    let parent_root = fuzzed_root(input);
    let (block, execution, proof) = fuzzed_block(input, fork, slot, parent_root);
    let reference = HeaderReference {
        body_root: block.body_root(),
        execution,
        proof,
    };

    let header = block_to_light_client_header(&block);
    assert_eq!(header.fork_name(), fork, "{fork}: the header's fork");
    let beacon = shared::BeaconBlockHeader {
        slot,
        proposer_index: block.proposer_index(),
        parent_root,
        state_root: block.state_root(),
        body_root: reference.body_root,
    };
    assert_eq!(*header.beacon(), beacon, "{fork}: the beacon header");
    for later in later_forks(fork) {
        let upgraded = upgrade_light_client_data(header.clone(), later, &config)
            .expect("a header is brought forward to any later fork");
        assert_eq!(
            upgraded.fork_name(),
            later,
            "{fork}: an upgraded header's fork"
        );
        assert_eq!(upgraded.beacon(), header.beacon(), "{fork} as {later}");
        reference.check(fork, &upgraded, &config);
    }

    // Changed in the schema whose branch proves the most.
    let (leaf, proof) = reference.block_hash();
    let Some(proof) = proof else {
        check_no_execution_changed(input, fork, header, &config);
        return;
    };
    let padding = floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS) - proof.branch.len();
    check_changed(input, leaf, &proof, padding, reference.body_root);
}

/// A block from before capella says nothing about execution in any schema: a
/// nonzero byte where a later schema would prove some is refused.
fn check_no_execution_changed(
    input: &mut Input,
    fork: ForkName,
    header: LightClientHeader,
    config: &Config,
) {
    let upgraded = upgrade_light_client_data(header, ForkName::Gloas, config)
        .expect("a header is brought forward to any later fork");
    let LightClientHeader::Gloas(mut upgraded) = upgraded else {
        unreachable!("brought forward to gloas")
    };
    let flip = |input: &mut Input| 1 + input.below(255) as u8;
    if input.bool() {
        upgraded.execution_block_hash.0[input.below(32) as usize] ^= flip(input);
    } else {
        let node = input.below(upgraded.execution_branch.len() as u64) as usize;
        upgraded.execution_branch[node].0[input.below(32) as usize] ^= flip(input);
    }
    assert!(
        !is_valid_light_client_header(&LightClientHeader::Gloas(upgraded), config),
        "{fork}: execution data for a block without any was accepted"
    );
}

// ---------------------------------------------------------------------------
// Bootstraps
// ---------------------------------------------------------------------------

fn bootstraps(input: &mut Input) {
    let config = every_fork_config();
    let fork = FORKS[input.below(FORKS.len() as u64) as usize];
    let slot = fork_slot(fork) + input.below(preset::slots_per_epoch());
    let mut state = fuzzed_state(input, fork, slot);
    let parent_root = fuzzed_root(input);
    let (mut block, _, _) = fuzzed_block(input, fork, slot, parent_root);
    *state.latest_block_header_mut() = shared::BeaconBlockHeader {
        slot,
        proposer_index: block.proposer_index(),
        parent_root,
        state_root: Root::ZERO,
        body_root: block.body_root(),
    };
    state.apply_pending_mutations();
    let state_root = state.hash_tree_root();
    set_state_root(&mut block, state_root);
    // As an import leaves it, or as the specification has it.
    if input.bool() {
        state.latest_block_header_mut().state_root = state_root;
        state.apply_pending_mutations();
    }

    let fields = canonical(&state)
        .field_roots()
        .expect("the fork has a field list");
    let (root, proof) = container(&fields, fork == ForkName::Gloas, CURRENT_SYNC_COMMITTEE);
    assert_eq!(root, state_root, "{fork}: the state's field roots");
    let committee = state
        .sync_committees()
        .expect("altair and later have sync committees")
        .0
        .clone();

    let bootstrap = create_light_client_bootstrap(&state, &block)
        .unwrap_or_else(|err| panic!("{fork}: no bootstrap of a block and its state: {err}"));
    assert_eq!(bootstrap.fork_name(), fork);
    for later in later_forks(fork) {
        let upgraded = upgrade_light_client_data(bootstrap.clone(), later, &config)
            .expect("a bootstrap is brought forward to any later fork");
        let what = format!("a {fork} bootstrap in {later}'s schema");
        assert_eq!(upgraded.current_sync_committee(), &committee, "{what}");
        let branch = upgraded.current_sync_committee_branch();
        assert_eq!(
            branch.len(),
            floorlog2(StateGindices::of(later).current_sync_committee),
            "{what}: the branch's length"
        );
        let leaf = committee.hash_tree_root();
        check_proof(&what, leaf, branch, &proof, state_root);
        check_store_starts(&what, &upgraded, &config);
    }

    let padding =
        floorlog2(StateGindices::of(ForkName::Gloas).current_sync_committee) - proof.branch.len();
    check_changed(
        input,
        committee.hash_tree_root(),
        &proof,
        padding,
        state_root,
    );
}

fn set_state_root(block: &mut SignedBeaconBlock, state_root: Root) {
    match block {
        SignedBeaconBlock::Altair(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Bellatrix(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Capella(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Deneb(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Electra(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Fulu(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Gloas(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Heze(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Phase0(_) | SignedBeaconBlock::Pq(_) | SignedBeaconBlock::Lean(_) => {
            unreachable!("has no light client data")
        }
    }
}

/// A light client trusting the bootstrap's block starts from it.
fn check_store_starts(what: &str, bootstrap: &LightClientBootstrap, config: &Config) {
    let trusted = bootstrap.header().beacon().hash_tree_root();
    let store = initialize_light_client_store(trusted, bootstrap, config)
        .unwrap_or_else(|err| panic!("{what} is refused: {err}"));
    assert_eq!(
        store.current_sync_committee,
        *bootstrap.current_sync_committee(),
        "{what}: the committee the store starts with"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference's own layouts put every field the light client proves
    /// where the specification's generalized indices say.
    #[test]
    fn the_reference_numbers_fields_as_the_specification_does() {
        let gindex = |fields: usize, is_progressive: bool, index: usize| {
            container(&vec![Root::ZERO; fields], is_progressive, index)
                .1
                .gindex
        };
        // Altair's state has 24 fields, electra's 37, gloas's 47.
        assert_eq!(gindex(24, false, 22), 54);
        assert_eq!(gindex(24, false, 23), 55);
        assert_eq!(concat_gindices(gindex(24, false, 20), 3), 105);
        assert_eq!(gindex(37, false, 22), 86);
        assert_eq!(gindex(37, false, 23), 87);
        assert_eq!(concat_gindices(gindex(37, false, 20), 3), 169);
        assert_eq!(gindex(47, true, 22), 2945);
        assert_eq!(gindex(47, true, 23), 2946);
        assert_eq!(concat_gindices(gindex(47, true, 20), 3), 735);
        // A block hash in capella's payload header, and in deneb's, within the
        // body's eleventh or twelfth field.
        assert_eq!(gindex(12, false, 9), 25);
        assert_eq!(concat_gindices(25, gindex(15, false, 12)), 412);
        assert_eq!(concat_gindices(25, gindex(17, false, 12)), 812);
    }
}
