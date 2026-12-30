//! A hand-built PQ chain, for the tests that follow one: a genesis anchor at
//! the PQ fork with real leanXMSS and leanVRF keys, and signed blocks
//! carrying signed attestations on top of it.
//!
//! Every signature is real: a block's leanXMSS signature, its leanVRF RANDAO
//! reveal, and each attester's own leanXMSS signature in an attestation. Every
//! block's state root is its post-state's. The keys are pruned over the
//! leaves and slots a test chain reaches, so they are cheap to build and
//! still verify under the specification's checks.
//!
//! Nothing here goes through block production: a block is put together field
//! by field and run through the state transition, so a test built on this
//! does not depend on the code it would otherwise be checking.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ethlambda_crypto::{lean_vrf, lean_xmss};
use ethlambda_storage::backend::InMemoryBackend;

use crate::beacon::block_production::advance_to_slot;
use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{
    BeaconBlockHeader, BeaconState, Checkpoint, Fork, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, gloas, heze, pq,
};
use crate::beacon::execution_block_hash::compute_execution_block_hash;
use crate::beacon::fork::ForkName;
use crate::beacon::fork_choice::{self, DataAvailability, PayloadValidity, Store};
use crate::beacon::helpers::accessors::{
    CommitteeCache, CommitteeCacheExt as _, get_beacon_proposer_index, get_block_root_at_slot,
    get_current_epoch, get_domain, get_randao_mix,
};
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::helpers::pq::compute_xmss_signing_root;
use crate::beacon::helpers::test_state::with_validators_at;
use crate::beacon::preset;
use crate::beacon::primitives::{
    Bytes32, Domain, ExecutionBlockHash, Gwei, HashTreeRoot as _, Root, Slot, ValidatorIndex,
    VrfRoot, XmssPubkey, XmssSignature,
};
use crate::beacon::stf::block::BlockProcessingOptions;
use crate::beacon::stf::{self, OwnedBlockCaches};

/// The execution head the anchor names; every block of the chain builds on
/// its parent's empty payload unless a test says otherwise.
pub const EXECUTION_HEAD: ExecutionBlockHash = ExecutionBlockHash::repeat_byte(0x10);

const GAS_LIMIT: u64 = 30_000_000;

/// A network on which PQ is the fork from genesis, with `core_size` and
/// `orbit_size` for its attesting sets.
pub fn config(core_size: u64, orbit_size: u64) -> Config {
    let mut config = ForkName::ALL
        .into_iter()
        .filter(|&fork| fork <= ForkName::Pq)
        .fold(Config::mainnet(), |config, fork| {
            config.with_fork_epoch(fork, 0)
        });
    config.core_size = crate::beacon::config::CoreSize(core_size);
    config.orbit_size = crate::beacon::config::OrbitSize(orbit_size);
    config
}

/// Every validator's keys: a leanXMSS key over a range of leaves, a leanVRF
/// key over a range of slots, and the next unused leaf, so no leaf signs
/// twice.
pub struct Signers {
    xmss: Vec<lean_xmss::SecretKey>,
    vrf: Vec<lean_vrf::VrfKey>,
    next_leaf: Vec<AtomicU64>,
}

impl Signers {
    /// `count` validators' keys, each XMSS key over leaves `0..=leaves - 1`
    /// and each VRF key over slots `0..=slots - 1`.
    pub fn new(count: usize, leaves: u64, slots: u64) -> Self {
        let mut xmss = Vec::with_capacity(count);
        let mut vrf = Vec::with_capacity(count);
        for index in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
            seed[31] = 0x51;
            xmss.push(
                lean_xmss::SecretKey::pruned(&seed, 0..=leaves - 1).expect("a non-empty range"),
            );
            seed[31] = 0x52;
            vrf.push(lean_vrf::VrfKey::pruned(seed, 0..=slots - 1).expect("a non-empty range"));
        }
        let next_leaf = (0..count).map(|_| AtomicU64::new(0)).collect();
        Self {
            xmss,
            vrf,
            next_leaf,
        }
    }

    pub fn len(&self) -> usize {
        self.xmss.len()
    }

    pub fn is_empty(&self) -> bool {
        self.xmss.is_empty()
    }

    pub fn pubkey(&self, index: ValidatorIndex) -> XmssPubkey {
        XmssPubkey(self.xmss[index as usize].public_key().to_bytes())
    }

    pub fn vrf_root(&self, index: ValidatorIndex) -> VrfRoot {
        self.vrf[index as usize].root()
    }

    /// `index`'s signature over `object_root` under `domain`, at its next
    /// unused leaf.
    pub fn sign(&self, index: ValidatorIndex, object_root: Root, domain: Domain) -> XmssSignature {
        let leaf = self.next_leaf[index as usize].fetch_add(1, Ordering::Relaxed);
        let message = compute_xmss_signing_root(object_root, domain);
        self.xmss[index as usize]
            .sign(&message, leaf)
            .expect("the key holds enough leaves for the chain")
            .into()
    }

    /// `index`'s RANDAO reveal for `slot`: its VRF secret for the slot and
    /// the leaf's branch.
    pub fn vrf_proof(&self, index: ValidatorIndex, slot: Slot) -> pq::VrfProof {
        let proof = self.vrf[index as usize]
            .proof(slot)
            .expect("the key covers the chain's slots");
        lean_vrf::proof_to_values(&proof)
            .to_vec()
            .try_into()
            .expect("a proof is VRF_TREE_DEPTH + 1 values")
    }
}

/// A block and its post-state.
pub struct Link {
    pub block: SignedBeaconBlock,
    pub root: Root,
    pub post: BeaconState,
}

impl Link {
    /// This anchor on a chain whose genesis was at `genesis_time` (Unix
    /// seconds), for a test that runs on the wall clock. For an anchor only:
    /// a block built on it commits to its state.
    pub fn at_genesis_time(mut self, genesis_time: u64) -> Self {
        match (&mut self.post, &mut self.block) {
            (BeaconState::Pq(state), SignedBeaconBlock::Pq(block)) => {
                state.genesis_time = genesis_time;
                block.message.state_root = state.hash_tree_root();
            }
            (BeaconState::Heze(state), SignedBeaconBlock::Heze(block)) => {
                state.genesis_time = genesis_time;
                block.message.state_root = state.hash_tree_root();
            }
            _ => panic!("an anchor of this module"),
        }
        self.root = self.block.message_hash_tree_root();
        self
    }
}

/// A PQ genesis: `signers`' validators, all active at 32 ETH, the attesting
/// sets, proposer lookahead and payload timeliness committees derived from
/// them, and the block it is the post-state of. Even validators have a sweep
/// threshold of 2,048 ETH and odd ones of 32 ETH, whose balance above it the
/// sweep pays out (the thresholds the Izar upgrade gives compounding and
/// `0x01` credentials). `balances` overrides a validator's balance, its
/// effective balance following up to its sweep threshold.
pub fn genesis(signers: &Signers, config: &Config, balances: &[(ValidatorIndex, Gwei)]) -> Link {
    genesis_of(signers, signers.len(), config, balances)
}

/// [`genesis`] with the first `validators` of `signers` as its validators,
/// the rest left for other signers of the chain (a builder).
pub fn genesis_of(
    signers: &Signers,
    validators: usize,
    config: &Config,
    balances: &[(ValidatorIndex, Gwei)],
) -> Link {
    let keys: Vec<(XmssPubkey, VrfRoot)> = (0..validators as ValidatorIndex)
        .map(|index| (signers.pubkey(index), signers.vrf_root(index)))
        .collect();
    genesis_with_keys(&keys, config, balances)
}

/// [`genesis`] with `keys`' leanXMSS keys and VRF roots for its validators,
/// in index order: for a test whose keys come from elsewhere (a validator
/// client's keystores).
pub fn genesis_with_keys(
    keys: &[(XmssPubkey, VrfRoot)],
    config: &Config,
    balances: &[(ValidatorIndex, Gwei)],
) -> Link {
    let mut state = with_validators_at(ForkName::Pq, keys.len());
    {
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built as PQ")
        };
        let records: Vec<pq::Validator> = inner
            .validators
            .iter()
            .enumerate()
            .map(|(index, validator)| {
                let record = validator.record();
                let mut credentials = Bytes32::ZERO;
                credentials.0[0] = if index % 2 == 0 {
                    constants::COMPOUNDING_WITHDRAWAL_PREFIX
                } else {
                    constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX
                };
                credentials.0[12..].fill(index as u8 + 1);
                let heze_record = crate::beacon::containers::shared::Validator {
                    withdrawal_credentials: credentials,
                    effective_balance: record.effective_balance,
                    activation_eligibility_epoch: 0,
                    activation_epoch: 0,
                    exit_epoch: constants::FAR_FUTURE_EPOCH,
                    withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
                    ..Default::default()
                };
                crate::beacon::helpers::test_state::pq_record_from(
                    &heze_record,
                    keys[index].0,
                    keys[index].1,
                )
            })
            .collect();
        inner.validators = records.into();
        inner.slot = constants::GENESIS_SLOT;
        let version = config.fork_version(ForkName::Pq);
        inner.fork = Fork {
            previous_version: version,
            current_version: version,
            epoch: constants::GENESIS_EPOCH,
        };
        inner.genesis_validators_root = Root::repeat_byte(0x9e);
        inner.latest_block_hash = EXECUTION_HEAD;
        inner.latest_execution_payload_bid = gloas::ExecutionPayloadBid {
            parent_block_hash: EXECUTION_HEAD,
            block_hash: ExecutionBlockHash::repeat_byte(0x11),
            gas_limit: GAS_LIMIT,
            slot: constants::GENESIS_SLOT,
            builder_index: constants::BUILDER_INDEX_SELF_BUILD,
            execution_requests_root: pq::ExecutionRequests::default().hash_tree_root(),
            ..Default::default()
        };
        inner.latest_block_header = BeaconBlockHeader {
            slot: constants::GENESIS_SLOT,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body_root: pq::BeaconBlockBody::empty().hash_tree_root(),
        };
        inner.previous_justified_checkpoint = Checkpoint::default();
        inner.current_justified_checkpoint = Checkpoint::default();
        inner.finalized_checkpoint = Checkpoint::default();
    }
    for &(index, balance) in balances {
        *state.balance_mut(index).expect("a genesis validator") = balance;
        let validator = state.pq_validator_mut(index).expect("a genesis validator");
        let maximum = validator.max_effective_balance();
        validator.record_mut().effective_balance =
            (balance - balance % preset::EFFECTIVE_BALANCE_INCREMENT).min(maximum);
    }
    crate::beacon::upgrade::initialize_pq_genesis(&mut state, config).expect("a PQ genesis");
    state.apply_pending_mutations();

    let message = pq::BeaconBlock {
        slot: constants::GENESIS_SLOT,
        proposer_index: 0,
        parent_root: Root::ZERO,
        state_root: state.hash_tree_root(),
        body: pq::BeaconBlockBody::empty(),
    };
    let root = message.hash_tree_root();
    Link {
        block: SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
            message,
            signature: XmssSignature::default(),
        })),
        root,
        post: state,
    }
}

/// What a block built by [`build_block`] carries besides its header, bid and
/// RANDAO reveal.
#[derive(Default, Clone)]
pub struct Contents {
    pub attestations: Vec<pq::Attestation>,
    pub proposer_slashings: Vec<pq::ProposerSlashing>,
    pub attester_slashings: Vec<pq::AttesterSlashing>,
    pub graffiti: Bytes32,
}

/// Which of its parent's two nodes a block builds on.
#[derive(Clone, Copy)]
pub enum Parent<'a> {
    /// The parent's payload was not revealed, or is not built on.
    Empty,
    /// The parent's payload, whose envelope carried these requests.
    Full(&'a pq::ExecutionRequests),
}

/// The unsigned block at `slot` on `parent_post` carrying `contents`, its
/// state root filled in when the block is valid, and its pre-state (the
/// parent advanced to `slot`). The block builds on its parent's empty
/// payload, self-built.
pub fn unsigned_block(
    parent_post: &BeaconState,
    slot: Slot,
    signers: &Signers,
    contents: &Contents,
    config: &Config,
) -> (
    pq::BeaconBlock,
    BeaconState,
    crate::beacon::error::Result<BeaconState>,
) {
    unsigned_block_on(
        parent_post,
        slot,
        signers,
        contents,
        Parent::Empty,
        &pq::ExecutionRequests::default(),
        config,
    )
}

/// [`unsigned_block`] on the parent node `parent` names, its own payload
/// carrying `requests`.
pub fn unsigned_block_on(
    parent_post: &BeaconState,
    slot: Slot,
    signers: &Signers,
    contents: &Contents,
    parent: Parent<'_>,
    requests: &pq::ExecutionRequests,
    config: &Config,
) -> (
    pq::BeaconBlock,
    BeaconState,
    crate::beacon::error::Result<BeaconState>,
) {
    unsigned_block_naming(
        parent_post,
        slot,
        signers,
        contents,
        parent,
        requests,
        None,
        config,
    )
}

/// [`unsigned_block_on`], its bid naming the payload hash `payload_hash`, or
/// one made up from the slot and the parent.
#[allow(clippy::too_many_arguments)]
fn unsigned_block_naming(
    parent_post: &BeaconState,
    slot: Slot,
    signers: &Signers,
    contents: &Contents,
    parent: Parent<'_>,
    requests: &pq::ExecutionRequests,
    payload_hash: Option<ExecutionBlockHash>,
    config: &Config,
) -> (
    pq::BeaconBlock,
    BeaconState,
    crate::beacon::error::Result<BeaconState>,
) {
    let state = advance_to_slot(parent_post, slot, config).expect("the slot advances");
    let family = state.gloas_family().expect("a PQ state");
    let (parent_block_hash, parent_execution_requests) = match parent {
        Parent::Empty => (*family.latest_block_hash, pq::ExecutionRequests::default()),
        Parent::Full(requests) => (
            family.latest_execution_payload_bid.block_hash,
            requests.clone(),
        ),
    };
    let proposer = get_beacon_proposer_index(&state).expect("a proposer");
    let parent_root = state.latest_block_header().hash_tree_root();
    let prev_randao = get_randao_mix(&state, get_current_epoch(&state));

    let mut block_hash = [0u8; 32];
    block_hash[..8].copy_from_slice(&slot.to_le_bytes());
    block_hash[8..16].copy_from_slice(&parent_root.0[..8]);
    block_hash[31] = 0xbb;
    let payload_hash = payload_hash.unwrap_or(ExecutionBlockHash::from_slice(&block_hash));

    let mut body = pq::BeaconBlockBody::empty();
    body.randao_reveal = signers.vrf_proof(proposer, slot);
    body.graffiti = contents.graffiti;
    body.attestations = contents
        .attestations
        .clone()
        .try_into()
        .expect("a test packs at most MAX_ATTESTATIONS_IZAR");
    body.proposer_slashings = contents
        .proposer_slashings
        .clone()
        .try_into()
        .expect("a test packs at most MAX_PROPOSER_SLASHINGS");
    body.attester_slashings = contents
        .attester_slashings
        .clone()
        .try_into()
        .expect("a test packs at most MAX_ATTESTER_SLASHINGS_IZAR");
    body.signed_execution_payload_bid = pq::SignedExecutionPayloadBid {
        message: gloas::ExecutionPayloadBid {
            parent_block_hash,
            parent_block_root: parent_root,
            block_hash: payload_hash,
            prev_randao,
            gas_limit: GAS_LIMIT,
            builder_index: constants::BUILDER_INDEX_SELF_BUILD,
            slot,
            execution_requests_root: requests.hash_tree_root(),
            ..Default::default()
        },
        signature: XmssSignature::default(),
    };
    body.parent_execution_requests = parent_execution_requests;
    let mut block = pq::BeaconBlock {
        slot,
        proposer_index: proposer,
        parent_root,
        state_root: Root::ZERO,
        body,
    };
    let mut post = state.clone();
    let processed = stf::pq::process_block(
        &mut post,
        &block,
        config,
        OwnedBlockCaches::default().caches(),
        BlockProcessingOptions::default(),
    );
    let outcome = processed.map(|()| {
        post.apply_pending_mutations();
        block.state_root = post.hash_tree_root();
        post
    });
    (block, state, outcome)
}

/// A signed block at `slot` on `parent_post` carrying `contents`.
///
/// Panics when the block is not valid.
pub fn build_block(
    parent_post: &BeaconState,
    slot: Slot,
    signers: &Signers,
    contents: &Contents,
    config: &Config,
) -> Link {
    let (block, pre, post) = unsigned_block(parent_post, slot, signers, contents, config);
    let post = post.expect("the block is valid");
    let signed = sign_block(&pre, block, signers);
    let root = signed.message_hash_tree_root();
    Link {
        block: signed,
        root,
        post,
    }
}

/// A signed block at `slot` on `parent_post` carrying `contents`, on the
/// parent node `parent` names, whose payload carries `requests`, and the envelope revealing that
/// payload, signed by the self-building proposer.
///
/// Panics when the block is not valid.
pub fn build_revealed(
    parent_post: &BeaconState,
    slot: Slot,
    signers: &Signers,
    contents: &Contents,
    parent: Parent<'_>,
    requests: &pq::ExecutionRequests,
    config: &Config,
) -> (Link, SignedExecutionPayloadEnvelope) {
    // The payload's hash covers what the post-state expects of it, and the bid
    // in the block names the hash. Neither the execution head it builds on
    // nor the withdrawals depends on the hash, so a first block with a
    // placeholder says what the payload must carry.
    let on = |block_hash| {
        let (block, pre, post) = unsigned_block_naming(
            parent_post,
            slot,
            signers,
            contents,
            parent,
            requests,
            block_hash,
            config,
        );
        (block, pre, post.expect("the block is valid"))
    };
    let (_, _, draft) = on(None);
    let family = draft.gloas_family().expect("a PQ state");
    let bid = family.latest_execution_payload_bid;
    let mut payload = gloas::ExecutionPayload {
        parent_hash: *family.latest_block_hash,
        fee_recipient: Default::default(),
        state_root: Bytes32::repeat_byte(1),
        receipts_root: Bytes32::repeat_byte(2),
        logs_bloom: crate::beacon::containers::bellatrix::LogsBloom::try_from(vec![
            0u8;
            preset::BYTES_PER_LOGS_BLOOM
        ])
        .expect("a bloom of the right length"),
        prev_randao: bid.prev_randao,
        block_number: slot,
        gas_limit: bid.gas_limit,
        gas_used: 0,
        timestamp: stf::bellatrix::compute_timestamp_at_slot(&draft, slot, config),
        extra_data: Default::default(),
        base_fee_per_gas: crate::beacon::primitives::Uint256::from_u128(7),
        block_hash: ExecutionBlockHash::ZERO,
        transactions: Default::default(),
        withdrawals: family.payload_expected_withdrawals.clone(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        block_access_list: Default::default(),
        slot_number: slot,
    };
    payload.block_hash = compute_execution_block_hash(
        &payload,
        draft.latest_block_header().parent_root,
        &stf::heze::get_execution_requests_list(requests),
    );
    let (block, pre, post) = on(Some(payload.block_hash));
    let proposer = block.proposer_index;
    let parent_root = block.parent_root;
    let signed = sign_block(&pre, block, signers);
    let root = signed.message_hash_tree_root();
    let message = pq::ExecutionPayloadEnvelope {
        payload,
        execution_requests: requests.clone(),
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        beacon_block_root: root,
        parent_beacon_block_root: parent_root,
    };
    let domain = get_domain(&post, constants::DOMAIN_BEACON_BUILDER, None);
    let signature = signers.sign(proposer, message.hash_tree_root(), domain);
    let envelope =
        SignedExecutionPayloadEnvelope::Pq(Box::new(pq::SignedExecutionPayloadEnvelope {
            message,
            signature,
        }));
    (
        Link {
            block: signed,
            root,
            post,
        },
        envelope,
    )
}

/// `block` signed by its proposer under `pre`'s proposer domain.
pub fn sign_block(
    pre: &BeaconState,
    block: pq::BeaconBlock,
    signers: &Signers,
) -> SignedBeaconBlock {
    let domain = get_domain(pre, constants::DOMAIN_BEACON_PROPOSER, None);
    let signature = signers.sign(block.proposer_index, block.hash_tree_root(), domain);
    SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
        message: block,
        signature,
    }))
}

/// The attestation data a validator of `slot`'s committees votes on the head
/// `head_root` (the block at `slot`, whose post-state is `post`).
pub fn attestation_data(
    post: &BeaconState,
    slot: Slot,
    head_root: Root,
) -> crate::beacon::containers::AttestationData {
    let epoch = compute_epoch_at_slot(slot);
    let epoch_start = compute_start_slot_at_epoch(epoch);
    let target_root = if epoch_start == slot {
        head_root
    } else {
        get_block_root_at_slot(post, epoch_start).expect("the epoch's first slot is behind")
    };
    crate::beacon::containers::AttestationData {
        slot,
        index: 0,
        beacon_block_root: head_root,
        source: post.current_justified_checkpoint(),
        target: Checkpoint {
            epoch,
            root: target_root,
        },
    }
}

/// One attestation per committee of `slot`, each by the members `attests`
/// keeps, on `data`, every attester signing under `post`'s attester domain
/// for the target epoch. A committee with no member kept gives none.
pub fn attestations(
    post: &BeaconState,
    data: crate::beacon::containers::AttestationData,
    signers: &Signers,
    attests: impl Fn(ValidatorIndex) -> bool,
) -> Vec<pq::Attestation> {
    let committees = CommitteeCache::default();
    let epoch_committees = committees.committees(post, data.target.epoch);
    let domain = get_domain(
        post,
        constants::DOMAIN_BEACON_ATTESTER,
        Some(data.target.epoch),
    );
    let data_root = data.hash_tree_root();
    let mut out = Vec::new();
    for committee_index in 0..epoch_committees.committees_per_slot() {
        let committee = epoch_committees
            .committee(data.slot, committee_index)
            .expect("a committee of the slot");
        let mut bits = gloas::AggregationBits::with_length(committee.len())
            .expect("a committee fits a slot's validators");
        let mut attesters: Vec<ValidatorIndex> = Vec::new();
        for (position, member) in committee.iter().enumerate() {
            if attests(*member) {
                bits.set(position, true).expect("within the committee");
                attesters.push(*member);
            }
        }
        if attesters.is_empty() {
            continue;
        }
        attesters.sort_unstable();
        let signatures: Vec<XmssSignature> = attesters
            .iter()
            .map(|index| signers.sign(*index, data_root, domain))
            .collect();
        let mut committee_bits = crate::beacon::containers::electra::CommitteeBits::default();
        committee_bits
            .set(committee_index as usize, true)
            .expect("a committee index below MAX_COMMITTEES_PER_SLOT");
        out.push(pq::Attestation {
            aggregation_bits: bits,
            data,
            signature: signatures.try_into().expect("at most a slot's attesters"),
            committee_bits,
        });
    }
    out
}

/// [`attestations`] as the subnet carries them: one signed
/// [`pq::SingleAttestation`] per member of `data.slot`'s committees `attests`
/// keeps. `state` must hold the target epoch's attesting set.
pub fn single_attestations(
    state: &BeaconState,
    data: crate::beacon::containers::AttestationData,
    signers: &Signers,
    attests: impl Fn(ValidatorIndex) -> bool,
) -> Vec<pq::SingleAttestation> {
    let committees = CommitteeCache::default();
    let epoch_committees = committees.committees(state, data.target.epoch);
    let mut out = Vec::new();
    for committee_index in 0..epoch_committees.committees_per_slot() {
        let committee = epoch_committees
            .committee(data.slot, committee_index)
            .expect("a committee of the slot");
        for &attester_index in committee.iter().filter(|index| attests(**index)) {
            out.push(sign_single(
                state,
                data,
                committee_index,
                attester_index,
                signers,
            ));
        }
    }
    out
}

/// `attester_index`'s vote for `data`, claiming a seat in `committee_index`,
/// signed with its key whether or not it has one.
pub fn sign_single(
    state: &BeaconState,
    data: crate::beacon::containers::AttestationData,
    committee_index: u64,
    attester_index: ValidatorIndex,
    signers: &Signers,
) -> pq::SingleAttestation {
    let domain = get_domain(
        state,
        constants::DOMAIN_BEACON_ATTESTER,
        Some(data.target.epoch),
    );
    pq::SingleAttestation {
        committee_index,
        attester_index,
        data,
        signature: signers.sign(attester_index, data.hash_tree_root(), domain),
    }
}

/// A double vote, `first` voting `data` and `second` the same target on
/// another head: the validators in both equivocated. Every signature is the
/// attester's own, under `state`'s attester domain.
pub fn double_vote(
    state: &BeaconState,
    data: crate::beacon::containers::AttestationData,
    signers: &Signers,
    first: &[ValidatorIndex],
    second: &[ValidatorIndex],
) -> pq::AttesterSlashing {
    let half = |indices: &[ValidatorIndex], data| {
        let signatures: Vec<XmssSignature> = indices
            .iter()
            .map(|&index| sign_single(state, data, 0, index, signers).signature)
            .collect();
        pq::IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().expect("a few indices"),
            data,
            signature: signatures.try_into().expect("a few signatures"),
        }
    };
    let mut conflicting = data;
    conflicting.beacon_block_root = Root::repeat_byte(0xcc);
    pq::AttesterSlashing {
        attestation_1: half(first, data),
        attestation_2: half(second, conflicting),
    }
}

/// A heze anchor whose every validator registered `signers`' keys long enough
/// ago to be finalized, for a chain that crosses the upgrade: its state, the
/// block it is the post-state of, and [`config`]'s network with the PQ fork
/// in the epoch after the anchor's instead of at genesis.
///
/// `signers` must hold `heze_test_chain::VALIDATORS` validators' keys.
pub fn heze_anchor(signers: &Signers, core_size: u64, orbit_size: u64) -> (Link, Config) {
    let crate::beacon::heze_test_chain::Anchor {
        mut state, block, ..
    } = crate::beacon::heze_test_chain::anchor();
    assert_eq!(state.validator_count(), signers.len());
    let BeaconState::Heze(inner) = &mut state else {
        unreachable!("built as heze")
    };
    for index in 0..signers.len() as ValidatorIndex {
        let mut pq_data = [0; 80];
        pq_data[..heze::PQ_PUBKEY_LENGTH].copy_from_slice(&signers.pubkey(index).0);
        pq_data[heze::PQ_PUBKEY_LENGTH..].copy_from_slice(signers.vrf_root(index).as_ref());
        inner
            .validator_pq_registrations
            .push(heze::ValidatorPqRegistration {
                validator_index: index,
                pq_data,
                target_index: index,
                sweep_threshold: 0,
                slot: 0,
            });
    }
    let fork_epoch = get_current_epoch(&state) + 1;
    let mut config =
        crate::beacon::heze_test_chain::config().with_fork_epoch(ForkName::Pq, fork_epoch);
    config.core_size = crate::beacon::config::CoreSize(core_size);
    config.orbit_size = crate::beacon::config::OrbitSize(orbit_size);

    let SignedBeaconBlock::Heze(mut block) = block else {
        unreachable!("built as heze")
    };
    block.message.state_root = state.hash_tree_root();
    let root = block.message.hash_tree_root();
    let link = Link {
        block: SignedBeaconBlock::Heze(block),
        root,
        post: state,
    };
    (link, config)
}

/// A store anchored at `anchor`, in memory.
pub fn store(anchor: &Link, config: &Config) -> Store {
    fork_choice::get_forkchoice_store(
        Arc::new(InMemoryBackend::new()),
        anchor.post.clone(),
        anchor.block.clone(),
        config,
    )
    .expect("an anchor store")
}

/// Moves `store`'s clock to the start of `slot`, unless it is past it.
pub fn tick_to(store: &mut Store, slot: Slot, config: &Config) {
    let slot = slot.max(fork_choice::get_current_slot(store, config));
    let genesis_time_ms = store.config().genesis_time_ms();
    fork_choice::on_tick(
        store,
        genesis_time_ms / 1000 + slot * config.slot_duration_ms / 1000,
        config,
    );
}

/// Imports `link`'s block into `store` at its own slot, with no execution
/// client to ask.
pub fn import(store: &mut Store, link: &Link, config: &Config) {
    tick_to(store, link.block.slot(), config);
    fork_choice::on_block(
        store,
        link.block.clone(),
        config,
        &DataAvailability::NotRequired,
        &PayloadValidity::NotRequired,
        &CommitteeCache::default(),
    )
    .unwrap_or_else(|error| panic!("block at {}: {error}", link.block.slot()));
}

/// Whether `index` is in the core of `epoch`'s attesting set on `state`.
pub fn in_core(state: &BeaconState, epoch: u64, index: ValidatorIndex) -> bool {
    crate::beacon::helpers::pq::get_attesting_set(state, epoch)
        .expect("an attesting set the state holds")
        .core
        .contains(&index)
}

/// Whether `index` is in the orbit of `epoch`'s attesting set on `state`.
pub fn in_orbit(state: &BeaconState, epoch: u64, index: ValidatorIndex) -> bool {
    crate::beacon::helpers::pq::get_attesting_set(state, epoch)
        .expect("an attesting set the state holds")
        .orbit
        .contains(&index)
}

/// A chain of one block per slot from `start` (on `anchor`) through `end`,
/// each block carrying the previous slot's attestations by every attesting
/// set member `attests` keeps. Returns every link, the anchor's first.
pub fn build_chain(
    anchor: Link,
    end: Slot,
    signers: &Signers,
    config: &Config,
    attests: impl Fn(&BeaconState, u64, ValidatorIndex) -> bool,
) -> Vec<Link> {
    let mut links = vec![anchor];
    let start = links[0].post.slot() + 1;
    for slot in start..=end {
        let parent = links.last().expect("the anchor at least");
        // The parent's own slot is voted on in this block; the genesis block
        // is no slot anyone attests to.
        let contents = if parent.post.slot() > constants::GENESIS_SLOT {
            let data = attestation_data(&parent.post, parent.post.slot(), parent.root);
            let epoch = data.target.epoch;
            let post = &parent.post;
            Contents {
                attestations: attestations(post, data, signers, |index| {
                    attests(post, epoch, index)
                }),
                ..Default::default()
            }
        } else {
            Contents::default()
        };
        let link = build_block(&parent.post, slot, signers, &contents, config);
        links.push(link);
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::stf::ExecutionEngine;

    /// The core and orbit sizes of the chains below, and their validators:
    /// more than the attesting set holds, so the active set and the attesting
    /// set differ and the orbit is drawn from more candidates than it seats.
    /// Sized by the preset, since every slot's committees must draw a payload
    /// timeliness committee, which needs `SLOTS_PER_EPOCH` attesters an epoch.
    fn core_size() -> u64 {
        2 * preset::slots_per_epoch()
    }

    fn orbit_size() -> u64 {
        preset::slots_per_epoch()
    }

    fn validators() -> usize {
        4 * preset::slots_per_epoch() as usize
    }

    fn signers(epochs: u64) -> Signers {
        let slots = epochs * preset::slots_per_epoch() + 2;
        Signers::new(validators(), 64, slots)
    }

    /// Every link re-applied through the whole state transition, the
    /// proposer's leanXMSS signature and the state root checked, on its
    /// parent's post-state.
    fn verify_links(links: &[Link], config: &Config) {
        for pair in links.windows(2) {
            let mut state = pair[0].post.clone();
            stf::state_transition(
                &mut state,
                &pair[1].block,
                true,
                config,
                &ExecutionEngine::valid(),
                OwnedBlockCaches::default().caches(),
            )
            .unwrap_or_else(|error| panic!("block at {}: {error}", pair[1].block.slot()));
            assert_eq!(state, pair[1].post);
        }
    }

    /// The attestations of a chain's blocks, by who signed them: core and
    /// orbit members of each attestation's target epoch.
    fn signers_by_role(links: &[Link]) -> (usize, usize) {
        let (mut core, mut orbit) = (0, 0);
        for pair in links.windows(2) {
            let SignedBeaconBlock::Pq(block) = &pair[1].block else {
                panic!("a PQ chain")
            };
            let state = &pair[0].post;
            for attestation in block.message.body.attestations.iter() {
                let indices = crate::beacon::helpers::pq::get_attesting_indices(
                    &advance_to_slot(
                        state,
                        block.message.slot,
                        &config(core_size(), orbit_size()),
                    )
                    .unwrap(),
                    attestation,
                    &CommitteeCache::default(),
                )
                .unwrap();
                for index in indices {
                    if in_core(state, attestation.data.target.epoch, index) {
                        core += 1;
                    } else if in_orbit(state, attestation.data.target.epoch, index) {
                        orbit += 1;
                    }
                }
            }
        }
        (core, orbit)
    }

    /// A PQ chain from genesis over five epochs, every attesting set member
    /// voting each slot: every block verifies (leanXMSS proposer and attester
    /// signatures, the leanVRF reveal, the state root), core and orbit
    /// members both attest, and the core's votes justify and finalize epoch
    /// after epoch.
    #[test]
    fn a_pq_chain_justifies_and_finalizes_on_signed_core_and_orbit_votes() {
        let config = config(core_size(), orbit_size());
        let epochs = 5;
        let signers = signers(epochs);
        let anchor = genesis(&signers, &config, &[]);
        let set = crate::beacon::helpers::pq::get_attesting_set(&anchor.post, 0)
            .unwrap()
            .clone();
        assert_eq!(set.core.len() as u64, core_size());
        assert_eq!(set.orbit.len() as u64, orbit_size());
        assert_eq!(set.orbit_candidate_count, validators() as u64 - core_size());

        let end = epochs * preset::slots_per_epoch();
        let links = build_chain(anchor, end, &signers, &config, |state, epoch, index| {
            in_core(state, epoch, index) || in_orbit(state, epoch, index)
        });
        verify_links(&links, &config);

        let (core, orbit) = signers_by_role(&links);
        assert!(core > 0 && orbit > 0, "core {core}, orbit {orbit}");

        // Justification and finality advance epoch after epoch: each epoch
        // boundary from the third on moves both.
        let mut last = (0, 0);
        for epoch in 3..=epochs {
            let state = &links[(epoch * preset::slots_per_epoch()) as usize].post;
            let justified = state.current_justified_checkpoint().epoch;
            let finalized = state.finalized_checkpoint().epoch;
            assert!(justified > last.0, "epoch {epoch}: justified {justified}");
            assert!(finalized >= last.1, "epoch {epoch}: finalized {finalized}");
            last = (justified, finalized);
        }
        let head = &links.last().unwrap().post;
        assert_eq!(head.current_justified_checkpoint().epoch, epochs - 1);
        assert_eq!(head.finalized_checkpoint().epoch, epochs - 2);
    }

    /// orb-devnet-1's genesis: 16,000 validators in three stake tiers (3,000
    /// at 8,192 ETH, 3,000 at 2,048 ETH, 10,000 at 32 to 100 ETH) under the
    /// network's own `CORE_SIZE` and `ORBIT_SIZE`, read back as `genesis.ssz`
    /// is. The core is both upper tiers and the 1,168 largest of the small
    /// tier, and every epoch's orbit is another draw of 1,024 from the 8,832
    /// left. Validators tied at the core's lowest balance are ranked by a hash
    /// of the epoch, so they alone change seats while no balance moves, within
    /// the entry churn. Genesis gives epochs 0 and 1 one core, so epoch 2's is
    /// the first where some do.
    #[test]
    fn orb_devnet_1s_genesis_seats_its_core_and_draws_an_orbit_each_epoch() {
        use std::collections::BTreeSet;

        use crate::beacon::helpers::{izar::deposit_sweep_threshold, pq as pq_helpers};
        use crate::beacon::primitives::ExecutionAddress;

        const ETH: Gwei = 1_000_000_000;
        let defaults = Config::mainnet();
        let config = config(defaults.core_size.0, defaults.orbit_size.0);
        assert_eq!((config.core_size.0, config.orbit_size.0), (7_168, 1_024));

        // The tiers interleave, so no rule passes by reading them off the
        // index order.
        let effective_balance = |index: u64| match index % 16 {
            0..3 => 8_192 * ETH,
            3..6 => 2_048 * ETH,
            small => (32 + (index / 16 * 10 + small - 6) % 69) * ETH,
        };
        // `0x02` credentials, one medium validator in three naming a sweep
        // threshold of 2,048 ETH and the rest none.
        let credentials = |index: u64| {
            let mut credentials = Bytes32::ZERO;
            credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
            if index % 16 == 3 {
                credentials.0[1..3].copy_from_slice(&2_048u16.to_le_bytes());
            }
            credentials.0[12..].fill(0x42);
            credentials
        };
        let keys: Vec<(XmssPubkey, VrfRoot)> = (0..16_000u64)
            .map(|index| {
                let mut key = [0; 40];
                key[..8].copy_from_slice(&index.to_le_bytes());
                (XmssPubkey(key), VrfRoot(key))
            })
            .collect();
        let mut state = genesis_with_keys(&keys, &config, &[]).post;
        for index in 0..keys.len() as ValidatorIndex {
            let balance = effective_balance(index);
            *state.balance_mut(index).unwrap() = balance;
            let credentials = credentials(index);
            let validator = state.pq_validator_mut(index).unwrap();
            let mut record = pq::ValidatorRecord::from(&*validator);
            record.execution_address = ExecutionAddress::from_slice(&credentials.0[12..]);
            record.max_effective_balance = deposit_sweep_threshold(&credentials);
            record.effective_balance = balance;
            *validator = record.into();
        }
        crate::beacon::upgrade::initialize_pq_genesis(&mut state, &config).unwrap();
        state.apply_pending_mutations();
        for (index, threshold) in [(0, 8_192), (3, 2_048), (4, 8_192), (6, 8_192)] {
            let validator = state.pq_validator(index).unwrap();
            assert_eq!(validator.max_effective_balance(), threshold * ETH);
        }
        let address = ExecutionAddress::repeat_byte(0x42);
        let mut validators = state.iter_pq_validators().unwrap();
        assert!(validators.all(|validator| validator.execution_address() == address));

        let loaded = BeaconState::from_ssz(ForkName::Pq, &state.to_ssz()).unwrap();
        assert_eq!(loaded.hash_tree_root(), state.hash_tree_root());

        let set = |state: &BeaconState, epoch| {
            pq_helpers::get_attesting_set(state, epoch).unwrap().clone()
        };
        let genesis = set(&loaded, 0);
        let core: BTreeSet<ValidatorIndex> = genesis.core.iter().copied().collect();
        assert_eq!(core.len(), 7_168);
        let (small_core, small_rest): (Vec<_>, Vec<_>) = (0..keys.len() as ValidatorIndex)
            .filter(|index| index % 16 >= 6)
            .partition(|index| core.contains(index));
        assert_eq!((small_core.len(), small_rest.len()), (1_168, 8_832));
        let balances = |indices: Vec<u64>| indices.into_iter().map(effective_balance);
        let lowest = balances(small_core).min().unwrap();
        assert!(lowest >= balances(small_rest).max().unwrap());

        // Through a whole epoch's transition, which draws epoch 2's set.
        let next = advance_to_slot(&loaded, preset::slots_per_epoch(), &config).unwrap();
        let sets = [genesis, set(&loaded, 1), set(&next, 2)];
        assert_eq!(sets[0].core, sets[1].core);
        for (epoch, set) in sets.iter().enumerate() {
            assert_eq!(set.orbit_candidate_count, 8_832);
            let seated: BTreeSet<ValidatorIndex> = set.core.iter().copied().collect();
            assert_eq!(seated.len(), 7_168);
            let orbit: BTreeSet<ValidatorIndex> = set.orbit.iter().copied().collect();
            assert_eq!(orbit.len(), 1_024);
            assert!(orbit.is_disjoint(&seated));
            // An entrant costs its balance, and twice that of whom it displaces.
            let entered = seated.difference(&core).count() as u64;
            let churn = pq_helpers::get_core_entry_churn_limit(&loaded, &config).unwrap();
            assert!(entered * 3 * lowest <= churn, "{entered} entered");
            if epoch == 2 {
                assert!(entered > 0, "no core seat changed hands");
                assert_ne!(seated, core);
            }
            for changed in seated.symmetric_difference(&core) {
                assert_eq!(effective_balance(*changed), lowest, "{changed}");
            }
        }
        assert_ne!(sets[0].orbit, sets[1].orbit);
        assert_ne!(sets[1].orbit, sets[2].orbit);
    }

    // -----------------------------------------------------------------------
    // Fork choice
    // -----------------------------------------------------------------------

    use std::sync::Arc;

    use ethlambda_storage::StorageBackend;
    use ethlambda_storage::backend::InMemoryBackend;

    use crate::beacon::fork_choice::{self, Attestation, DataAvailability, PayloadValidity, Store};

    /// The genesis time of every chain built here (the anchor's).
    /// One attestation per committee of `slot` voting for `head` (whose
    /// post-state names `slot`'s committees), by the members `attests` keeps.
    fn votes(
        head: &Link,
        slot: Slot,
        signers: &Signers,
        attests: impl Fn(ValidatorIndex) -> bool,
    ) -> Vec<pq::Attestation> {
        let epoch = compute_epoch_at_slot(slot);
        let epoch_start = compute_start_slot_at_epoch(epoch);
        let target_root = if head.post.slot() == epoch_start {
            head.root
        } else {
            get_block_root_at_slot(&head.post, epoch_start).expect("behind the head")
        };
        let data = crate::beacon::containers::AttestationData {
            slot,
            index: 0,
            beacon_block_root: head.root,
            source: head.post.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: target_root,
            },
        };
        attestations(&head.post, data, signers, attests)
    }

    fn voters(attestations: &[pq::Attestation], state: &BeaconState) -> Vec<ValidatorIndex> {
        attestations
            .iter()
            .flat_map(|attestation| {
                crate::beacon::helpers::pq::get_attesting_indices(
                    state,
                    attestation,
                    &CommitteeCache::default(),
                )
                .unwrap()
            })
            .collect()
    }

    /// A store at genesis, one epoch of chain imported, and two siblings on
    /// its head: `a` one slot on, `b` the slot after.
    struct Split {
        store: Store,
        backend: Arc<dyn StorageBackend>,
        signers: Signers,
        config: Config,
        a: Link,
        b: Link,
    }

    fn split() -> Split {
        let config = config(core_size(), orbit_size());
        let signers = signers(3);
        let anchor = genesis(&signers, &config, &[]);
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = fork_choice::get_forkchoice_store(
            Arc::clone(&backend),
            anchor.post.clone(),
            anchor.block.clone(),
            &config,
        )
        .expect("a PQ anchor");
        let spe = preset::slots_per_epoch();
        let chain = build_chain(anchor, spe, &signers, &config, |state, epoch, index| {
            in_core(state, epoch, index) || in_orbit(state, epoch, index)
        });
        for link in &chain[1..] {
            import(&mut store, link, &config);
        }
        let parent = chain.last().expect("a chain");
        let a = build_block(
            &parent.post,
            spe + 1,
            &signers,
            &Contents::default(),
            &config,
        );
        let graffiti = Bytes32::repeat_byte(0x0b);
        let b = build_block(
            &parent.post,
            spe + 2,
            &signers,
            &Contents {
                graffiti,
                ..Default::default()
            },
            &config,
        );
        import(&mut store, &a, &config);
        import(&mut store, &b, &config);
        Split {
            store,
            backend,
            signers,
            config,
            a,
            b,
        }
    }

    /// Hands `attestations` to fork choice from the wire.
    fn vote(split: &mut Split, attestations: &[pq::Attestation]) {
        for attestation in attestations {
            fork_choice::on_attestation(
                &mut split.store,
                &Attestation::Pq(attestation.clone()),
                false,
                &split.config,
                &CommitteeCache::default(),
            )
            .expect("a valid vote");
        }
    }

    /// Fork choice counts the core's votes only: on a split, one core vote
    /// outweighs every orbit vote for the other side, whichever side the core
    /// takes, though the orbit's stake behind its votes is the larger.
    #[test]
    fn a_core_vote_outweighs_orbit_votes_on_a_fork_split() {
        let spe = preset::slots_per_epoch();
        for core_side_is_a in [true, false] {
            let mut split = split();
            let (core_head, orbit_head) = if core_side_is_a {
                (&split.a, &split.b)
            } else {
                (&split.b, &split.a)
            };
            let state = core_head.post.clone();
            // The orbit votes from every slot from the later sibling's to the
            // epoch's end.
            let mut orbit_votes = Vec::new();
            for slot in spe + 2..2 * spe {
                orbit_votes.extend(votes(orbit_head, slot, &split.signers, |index| {
                    in_orbit(&state, 1, index)
                }));
            }
            // A single core member votes for the other side.
            let core_member = voters(
                &votes(core_head, spe + 3, &split.signers, |index| {
                    in_core(&state, 1, index)
                }),
                &state,
            )[0];
            let core_votes = votes(core_head, spe + 3, &split.signers, |index| {
                index == core_member
            });
            let orbit_voters = voters(&orbit_votes, &state);
            assert!(
                orbit_voters.len() > 1,
                "the orbit side has more stake behind it: {orbit_voters:?}"
            );

            tick_to(&mut split.store, 2 * spe, &split.config);
            vote(&mut split, &orbit_votes);
            vote(&mut split, &core_votes);
            let head = fork_choice::get_head(&mut split.store, &split.config).expect("a head");
            let expected = if core_side_is_a {
                split.a.root
            } else {
                split.b.root
            };
            assert_eq!(head, expected, "the core's side is the head");
        }
    }

    /// The payload timeliness committee's votes reach fork choice from the
    /// wire alone, each signed with leanXMSS and for the current slot; a vote
    /// with another's signature, or for a past slot, is refused. A restart
    /// keeps the head and reseeds the votes at `PTC_SIZE_IZAR`.
    #[test]
    fn ptc_votes_come_from_the_wire_and_the_head_survives_a_restart() {
        let mut split = split();
        let a = &split.a;
        let ptc = crate::beacon::helpers::gloas::get_ptc(&a.post, a.post.slot(), &split.config)
            .expect("a's committee");
        assert_eq!(ptc.len(), preset::ptc_size_izar());
        let data = gloas::PayloadAttestationData {
            beacon_block_root: a.root,
            slot: a.post.slot(),
            payload_present: true,
            blob_data_available: true,
        };
        let domain = get_domain(
            &a.post,
            constants::DOMAIN_PTC_ATTESTER,
            Some(compute_epoch_at_slot(data.slot)),
        );
        let member = ptc[0];
        let message = |validator_index: ValidatorIndex, signer: ValidatorIndex| {
            pq::PayloadAttestationMessage {
                validator_index,
                data,
                signature: split.signers.sign(signer, data.hash_tree_root(), domain),
            }
        };
        let good = message(member, member);
        let forged = message(member, (member + 1) % validators() as u64);

        // A past slot is refused.
        tick_to(&mut split.store, a.post.slot() + 2, &split.config);
        assert!(
            fork_choice::on_pq_payload_attestation_message(&mut split.store, &good, &split.config)
                .is_err()
        );
        // At the block's own slot: a forged signature is refused, the
        // member's own is recorded at each of its positions.
        let mut store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            split.a.post.clone(),
            split.a.block.clone(),
            &split.config,
        )
        .expect("a PQ anchor");
        tick_to(&mut store, a.post.slot(), &split.config);
        assert!(
            fork_choice::on_pq_payload_attestation_message(&mut store, &forged, &split.config)
                .is_err()
        );
        fork_choice::on_pq_payload_attestation_message(&mut store, &good, &split.config)
            .expect("the member's vote");
        let recorded = store.payload_timeliness_vote(&a.root).expect("a's votes");
        assert_eq!(recorded.len(), preset::ptc_size_izar());
        for (position, seat) in ptc.iter().enumerate() {
            assert_eq!(recorded[position], (*seat == member).then_some(true));
        }

        // Restart: same head, votes reseeded at PQ's committee size.
        let spe = preset::slots_per_epoch();
        tick_to(&mut split.store, 2 * spe, &split.config);
        let head = fork_choice::get_head(&mut split.store, &split.config).expect("a head");
        drop(split.store);
        let mut resumed = Store::from_db_state(Arc::clone(&split.backend))
            .expect("same version")
            .expect("a beacon directory");
        resumed
            .verify_anchor_states()
            .expect("anchor states persisted");
        resumed.repair_head().expect("head has a state");
        tick_to(&mut resumed, 2 * spe, &split.config);
        assert_eq!(
            fork_choice::get_head(&mut resumed, &split.config).expect("a head"),
            head
        );
        let reseeded = resumed
            .payload_timeliness_vote(&split.b.root)
            .expect("b's votes");
        assert_eq!(reseeded, vec![None; preset::ptc_size_izar()]);
        // The stored state, its attesting sets and registry included, is the
        // block's post-state, with its root cached into its own header as
        // every stored state's is.
        let mut state = (*resumed
            .get_state(&split.b.root)
            .unwrap()
            .expect("b's state"))
        .clone();
        assert_eq!(
            state.latest_block_header().state_root,
            split.b.post.hash_tree_root()
        );
        state.latest_block_header_mut().state_root = Root::ZERO;
        assert_eq!(state, split.b.post);
    }

    // -----------------------------------------------------------------------
    // Signature budgets and block production
    // -----------------------------------------------------------------------

    use crate::beacon::error::Error;
    use ethlambda_storage::pools::VerifiedVote;

    use crate::beacon::pq_block_production::{
        PqBlockInputs, assemble_pq_block, compute_block_attestations, pack_pq_attestations,
        pack_pq_slashings,
    };

    /// A chain of empty blocks over an epoch and a half whose orbit is large
    /// enough that sixteen slots' orbit votes exceed what a block can carry,
    /// on either preset, and each slot's votes by its orbit and its core.
    struct Pool {
        config: Config,
        signers: Signers,
        links: Vec<Link>,
        orbit_votes: Vec<pq::Attestation>,
        all_votes: Vec<pq::Attestation>,
    }

    fn pool() -> Pool {
        let spe = preset::slots_per_epoch();
        let per_slot = preset::max_orbit_attestation_signatures_per_block()
            / preset::MAX_ATTESTATIONS_IZAR as u64
            + 2;
        let (core, orbit) = (spe, per_slot * spe);
        let config = config(core, orbit);
        let signers = Signers::new((core + orbit + spe) as usize, 64, 2 * spe);
        let mut links = vec![genesis(&signers, &config, &[])];
        for slot in 1..=spe + spe / 2 {
            let parent = links.last().expect("the anchor at least");
            let link = build_block(&parent.post, slot, &signers, &Contents::default(), &config);
            links.push(link);
        }
        let (mut orbit_votes, mut all_votes) = (Vec::new(), Vec::new());
        for link in &links[1..] {
            let slot = link.post.slot();
            let epoch = compute_epoch_at_slot(slot);
            let data = attestation_data(&link.post, slot, link.root);
            orbit_votes.extend(attestations(&link.post, data, &signers, |index| {
                in_orbit(&link.post, epoch, index)
            }));
            all_votes.extend(attestations(&link.post, data, &signers, |_| true));
        }
        Pool {
            config,
            signers,
            links,
            orbit_votes,
            all_votes,
        }
    }

    impl Pool {
        fn head(&self) -> &Link {
            self.links.last().expect("a chain")
        }
    }

    fn signatures(attestations: &[pq::Attestation]) -> u64 {
        attestations
            .iter()
            .map(|attestation| attestation.signature.len() as u64)
            .sum()
    }

    /// The error a block fails with, by the name of its failing check.
    fn failing_check(outcome: crate::beacon::error::Result<BeaconState>) -> &'static str {
        match outcome {
            Ok(_) => panic!("the block is valid"),
            Err(Error::SpecAssert(check)) => check,
            Err(error) => panic!("another failure: {error}"),
        }
    }

    /// A block carrying more than `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK`
    /// orbit signatures is refused by that check and no other: the same block
    /// one attestation shorter, every vote still signed, is valid.
    #[test]
    fn a_block_over_the_orbit_signature_budget_is_refused() {
        let pool = pool();
        let budget = preset::max_orbit_attestation_signatures_per_block();
        let mut votes = pool.orbit_votes.clone();
        votes.sort_by_key(|attestation| std::cmp::Reverse(attestation.signature.len()));
        let mut packed: Vec<pq::Attestation> = Vec::new();
        for vote in votes {
            packed.push(vote);
            if signatures(&packed) > budget {
                break;
            }
        }
        assert!(
            packed.len() <= preset::MAX_ATTESTATIONS_IZAR && signatures(&packed) > budget,
            "{} attestations, {} signatures",
            packed.len(),
            signatures(&packed)
        );
        let slot = pool.head().post.slot() + 1;
        let block = |attestations: Vec<pq::Attestation>| {
            let contents = Contents {
                attestations,
                ..Default::default()
            };
            unsigned_block(
                &pool.head().post,
                slot,
                &pool.signers,
                &contents,
                &pool.config,
            )
            .2
        };
        assert_eq!(
            failing_check(block(packed.clone())),
            "process_operations: orbit_signature_count <= MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK"
        );
        packed.pop();
        assert!(signatures(&packed) <= budget);
        block(packed).expect("within the budget");
    }

    /// Every attester's own vote for each block of `pool`'s chain, as the
    /// attestation subnet delivered and the node pooled them.
    fn pooled(pool: &Pool) -> Vec<Arc<VerifiedVote>> {
        pool.links[1..]
            .iter()
            .flat_map(|link| {
                let data = attestation_data(&link.post, link.post.slot(), link.root);
                single_attestations(&link.post, data, &pool.signers, |_| true)
            })
            .map(|attestation| {
                let pubkey = pool.signers.pubkey(attestation.attester_index);
                Arc::new(VerifiedVote {
                    attestation,
                    pubkey,
                })
            })
            .collect()
    }

    /// An attester slashing that spends `signatures` of a block's budget.
    fn spending(signatures: u64) -> pq::AttesterSlashing {
        let attestation = |count: u64| pq::IndexedAttestation {
            attesting_indices: (0..count).collect::<Vec<_>>().try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        pq::AttesterSlashing {
            attestation_1: attestation(signatures),
            attestation_2: attestation(0),
        }
    }

    /// Single votes are packed one at a time, best first: what they make up
    /// is valid in a block, within every budget, the previous slot's data
    /// first. When the block's slashings leave fewer signatures than a data
    /// has votes, the data is cut to what is left rather than dropped.
    #[test]
    fn single_votes_are_packed_within_the_budgets_and_cut_to_them() {
        let pool = pool();
        let head = pool.head();
        let slot = head.post.slot() + 1;
        let state = advance_to_slot(&head.post, slot, &pool.config).unwrap();
        let votes = pooled(&pool);
        let pack = |votes: &[Arc<VerifiedVote>], slashings: &[pq::AttesterSlashing]| {
            compute_block_attestations(
                &state,
                votes,
                slashings,
                head.post.slot(),
                &CommitteeCache::default(),
            )
            .expect("the votes pack")
        };

        let packed = pack(&votes, &[]);
        assert!(packed.len() <= preset::MAX_ATTESTATIONS_IZAR);
        assert!(signatures(&packed) <= preset::max_attestation_signatures_per_block());
        assert_eq!(packed[0].data.slot, slot - 1, "the previous slot's first");
        let contents = Contents {
            attestations: packed.clone(),
            ..Default::default()
        };
        let (_, _, post) = unsigned_block(&head.post, slot, &pool.signers, &contents, &pool.config);
        let post = post.expect("the block is valid");

        // All but one signature of the budget spent elsewhere.
        assert!(packed[0].signature.len() > 1);
        let budget = preset::max_attestation_signatures_per_block();
        let cut = pack(&votes, &[spending(budget - 1)]);
        assert_eq!(signatures(&cut), 1);
        assert_eq!(cut[0].data, packed[0].data);
        assert!(pack(&votes, &[spending(budget)]).is_empty());

        // A vote a block already included earns nothing more.
        let next = advance_to_slot(&post, slot + 1, &pool.config).unwrap();
        let again =
            compute_block_attestations(&next, &votes, &[], slot, &CommitteeCache::default())
                .unwrap();
        let included: Vec<Root> = packed
            .iter()
            .map(|attestation| attestation.data.hash_tree_root())
            .collect();
        assert!(!again.iter().any(|attestation| {
            attestation.data.slot == slot - 1
                && included.contains(&attestation.data.hash_tree_root())
        }));
    }

    /// An observed packer call decides exactly what an unobserved one does,
    /// and reports its own counting: selected signatures by role, the
    /// candidates it assessed, the slashings' signatures and the budget left,
    /// and whether a cap left candidates unassessed. One whose ranking fails
    /// counted no vote and reports none, not zeros, but still reports the
    /// slashings' signatures and the budget they leave, which were fixed
    /// before it and stay in the block.
    #[test]
    fn an_observed_packer_packs_the_same_and_reports_its_counts() {
        use crate::beacon::observation::PackingObservation;
        use crate::beacon::pq_block_production::compute_block_attestations_observed;

        let pool = pool();
        let head = pool.head();
        let slot = head.post.slot() + 1;
        let state = advance_to_slot(&head.post, slot, &pool.config).unwrap();
        let votes = pooled(&pool);
        let pack = |slashings: &[pq::AttesterSlashing]| {
            let mut observed = PackingObservation::default();
            let packed = compute_block_attestations_observed(
                &state,
                &votes,
                slashings,
                head.post.slot(),
                &CommitteeCache::default(),
                Some(&mut observed),
            )
            .expect("the votes pack");
            let unobserved = compute_block_attestations(
                &state,
                &votes,
                slashings,
                head.post.slot(),
                &CommitteeCache::default(),
            )
            .unwrap();
            assert_eq!(packed, unobserved, "observing changes nothing");
            (packed, observed)
        };

        let budget = preset::max_attestation_signatures_per_block();
        let (packed, observed) = pack(&[]);
        assert!(observed.completed);
        assert!(observed.started.is_some() && observed.finished.is_some());
        assert!(observed.started.unwrap().1 <= observed.finished.unwrap().1);
        assert_eq!(
            observed.selected_core + observed.selected_orbit,
            signatures(&packed)
        );
        assert_eq!(observed.attester_slashing_signatures, Some(0));
        assert_eq!(observed.ordinary_limit, Some(budget));
        // The orbit's votes exceed what a block carries. Those past the cap
        // are passed over before their signature is looked at, so they are
        // not counted eligible, and the count says it is not of them all.
        let orbit_budget = preset::max_orbit_attestation_signatures_per_block();
        assert_eq!(observed.selected_orbit, orbit_budget);
        let eligible = observed.eligible.expect("candidates were assessed");
        assert_eq!(eligible.orbit, orbit_budget);
        assert!(eligible.core >= observed.selected_core);
        assert!(!eligible.complete);

        // The core's votes alone reach neither cap: every candidate is assessed.
        let orbit: std::collections::HashSet<ValidatorIndex> = votes
            .iter()
            .filter(|vote| {
                let epoch = vote.attestation.data.target.epoch;
                let set = crate::beacon::helpers::pq::get_attesting_set(&state, epoch).unwrap();
                set.orbit.contains(&vote.attestation.attester_index)
            })
            .map(|vote| vote.attestation.attester_index)
            .collect();
        let core_only: Vec<Arc<VerifiedVote>> = votes
            .iter()
            .filter(|vote| !orbit.contains(&vote.attestation.attester_index))
            .cloned()
            .collect();
        let observe = |votes: &[Arc<VerifiedVote>]| {
            let mut observed = PackingObservation::default();
            let packed = compute_block_attestations_observed(
                &state,
                votes,
                &[],
                head.post.slot(),
                &CommitteeCache::default(),
                Some(&mut observed),
            );
            (packed, observed)
        };
        let (packed, observed) = observe(&core_only);
        let eligible = observed.eligible.unwrap();
        assert!(signatures(&packed.unwrap()) < budget);
        assert_eq!((eligible.orbit, eligible.complete), (0, true));
        // One the group cap left out, as on mainnet's preset, counts too.
        assert!(eligible.core >= observed.selected_core);

        // One signature left: the ranking is cut short after it.
        let (cut, observed) = pack(&[spending(budget - 1)]);
        assert_eq!(signatures(&cut), 1);
        assert_eq!(observed.selected_core + observed.selected_orbit, 1);
        assert_eq!(observed.attester_slashing_signatures, Some(budget - 1));
        assert_eq!(observed.ordinary_limit, Some(1));
        assert!(!observed.eligible.unwrap().complete);

        // A vote of a validator the registry does not hold fails the ranking.
        let mut unknown = (*votes[0]).clone();
        unknown.attestation.attester_index = u64::MAX;
        let unknown = [Arc::new(unknown)];
        let (packed, observed) = observe(&unknown);
        assert!(packed.is_err());
        assert!(!observed.completed);
        assert!(observed.started.is_some() && observed.finished.is_some());
        assert_eq!(observed.eligible, None);
        assert_eq!(observed.attester_slashing_signatures, Some(0));
        assert_eq!(observed.ordinary_limit, Some(budget));
        // With slashings chosen ahead of it, their signatures are reported.
        let mut observed = PackingObservation::default();
        let packed = compute_block_attestations_observed(
            &state,
            &unknown,
            &[spending(budget - 1)],
            head.post.slot(),
            &CommitteeCache::default(),
            Some(&mut observed),
        );
        assert!(packed.is_err());
        assert!(!observed.completed);
        assert_eq!(observed.eligible, None);
        assert_eq!(observed.attester_slashing_signatures, Some(budget - 1));
        assert_eq!(observed.ordinary_limit, Some(1));

        // Packing a caller started earlier keeps that start.
        let mut started = PackingObservation::default();
        let at = started.start();
        compute_block_attestations_observed(
            &state,
            &votes,
            &[],
            head.post.slot(),
            &CommitteeCache::default(),
            Some(&mut started),
        )
        .unwrap();
        assert_eq!(started.started, Some(at));
    }

    /// A block's ordinary attestation signature phase, observed through the
    /// state transition and judged by its signatures alone: every position
    /// verified once on a valid block, and no more when it is run again; on a
    /// bad signature, the positions verified up to it and an invalid result;
    /// on another rule broken, what was verified before it; on a block that
    /// fails once its signatures passed, a valid phase; on a block with no
    /// attestation, no verification at all.
    #[test]
    fn the_signature_phase_is_observed_through_the_transition() {
        use crate::beacon::observation::{AttestationSignatureObserver, SignatureOutcome};

        let pool = pool();
        let head = pool.head();
        let slot = head.post.slot() + 1;
        let state = advance_to_slot(&head.post, slot, &pool.config).unwrap();
        let packed = compute_block_attestations(
            &state,
            &pooled(&pool),
            &[],
            head.post.slot(),
            &CommitteeCache::default(),
        )
        .unwrap();
        let input = signatures(&packed);
        assert!(input > 1);
        let contents = Contents {
            attestations: packed,
            ..Default::default()
        };
        let (block, pre, post) =
            unsigned_block(&head.post, slot, &pool.signers, &contents, &pool.config);
        post.expect("the block is valid");
        let run = |block: &pq::BeaconBlock, observer: &AttestationSignatureObserver| {
            let mut post = pre.clone();
            stf::pq::process_block(
                &mut post,
                block,
                &pool.config,
                OwnedBlockCaches::default().caches(),
                BlockProcessingOptions {
                    attestation_signatures: Some(observer),
                    ..Default::default()
                },
            )
            .is_ok()
        };
        let observe = |block: &pq::BeaconBlock| {
            let observer = AttestationSignatureObserver::default();
            (run(block, &observer), observer.phase())
        };
        let with_attestations = |attestations: Vec<pq::Attestation>| {
            let mut changed = block.clone();
            changed.body.attestations = attestations.try_into().unwrap();
            changed
        };
        let attestations = block.body.attestations.to_vec();
        assert!(attestations.len() > 1);

        let observer = AttestationSignatureObserver::default();
        for _ in 0..2 {
            assert!(run(&block, &observer));
            let phase = observer.phase();
            assert_eq!(phase.input_signatures, Some(input));
            assert_eq!(phase.fresh_verifications, input, "each position once");
            assert_eq!(phase.outcome, SignatureOutcome::Valid);
        }

        // The first attestation's second signature does not verify: the
        // attestations after it are never visited.
        let mut forged = attestations.clone();
        forged[0].signature[1].0[90] ^= 1;
        let (valid, phase) = observe(&with_attestations(forged));
        assert!(!valid);
        assert_eq!(phase.input_signatures, None);
        assert_eq!(phase.fresh_verifications, 2);
        assert_eq!(phase.outcome, SignatureOutcome::Invalid);

        // The second attestation breaks a rule before its signatures: the
        // first one's passed, and nothing says they did not.
        let first = attestations[0].signature.len() as u64;
        let mut misplaced = attestations[..2].to_vec();
        misplaced[1].data.index = 2;
        let (valid, phase) = observe(&with_attestations(misplaced));
        assert!(!valid);
        assert_eq!(phase.fresh_verifications, first);
        assert_eq!(phase.outcome, SignatureOutcome::CutShort);

        // The first one does: no signature was checked.
        let mut misplaced = attestations.clone();
        misplaced[0].data.index = 2;
        let (valid, phase) = observe(&with_attestations(misplaced));
        assert!(!valid);
        assert_eq!(phase.fresh_verifications, 0);
        assert_eq!(phase.outcome, SignatureOutcome::NotReached);

        // Every signature passes, then the block's orbit signatures are over
        // their cap: one attestation twice over, which each copy passes.
        let orbit_heavy = attestations
            .iter()
            .max_by_key(|attestation| {
                let body = with_attestations(vec![(*attestation).clone()]).body;
                crate::beacon::helpers::pq::get_orbit_attestation_signature_count(
                    &pre,
                    &body,
                    &CommitteeCache::default(),
                )
                .unwrap()
            })
            .unwrap();
        let copies = vec![orbit_heavy.clone(); preset::MAX_ATTESTATIONS_IZAR];
        let over = with_attestations(copies);
        let orbit = crate::beacon::helpers::pq::get_orbit_attestation_signature_count(
            &pre,
            &over.body,
            &CommitteeCache::default(),
        )
        .unwrap();
        assert!(orbit > preset::max_orbit_attestation_signatures_per_block());
        let (valid, phase) = observe(&over);
        assert!(!valid);
        assert_eq!(phase.outcome, SignatureOutcome::Valid);
        assert_eq!(phase.input_signatures, Some(phase.fresh_verifications));
        assert!(phase.fresh_verifications > 0);

        // No attestation: the step runs over nothing.
        let (empty, empty_pre, post) = unsigned_block(
            &head.post,
            slot,
            &pool.signers,
            &Contents::default(),
            &pool.config,
        );
        post.expect("the empty block is valid");
        let observer = AttestationSignatureObserver::default();
        let mut post = empty_pre;
        stf::pq::process_block(
            &mut post,
            &empty,
            &pool.config,
            OwnedBlockCaches::default().caches(),
            BlockProcessingOptions {
                attestation_signatures: Some(&observer),
                ..Default::default()
            },
        )
        .unwrap();
        let phase = observer.phase();
        assert_eq!(phase.input_signatures, Some(0));
        assert_eq!(phase.fresh_verifications, 0);
        assert_eq!(phase.outcome, SignatureOutcome::Valid);
    }

    /// A vote pooled under another key than the attester has on this branch
    /// is verified again, so one signed by somebody else is left out.
    #[test]
    fn a_vote_verified_under_another_key_is_checked_again() {
        let pool = pool();
        let head = pool.head();
        let state = advance_to_slot(&head.post, head.post.slot() + 1, &pool.config).unwrap();
        let votes = pooled(&pool);
        let vote = votes
            .iter()
            .find(|vote| vote.attestation.data.slot == head.post.slot())
            .expect("a vote for the head");
        let pack = |vote: VerifiedVote| {
            compute_block_attestations(
                &state,
                &[Arc::new(vote)],
                &[],
                head.post.slot(),
                &CommitteeCache::default(),
            )
            .unwrap()
        };
        let other_key = pool.signers.pubkey(vote.attestation.attester_index ^ 1);
        let mut elsewhere = (**vote).clone();
        elsewhere.pubkey = other_key;
        assert_eq!(pack(elsewhere.clone()).len(), 1, "the signature holds here");
        elsewhere.attestation.signature.0[90] ^= 1;
        assert!(pack(elsewhere).is_empty());
    }

    /// A pooled slashing is included for the validators both attestations
    /// name and no other, split where a block's budget needs it, and not at
    /// all once it would slash nobody.
    #[test]
    fn pooled_slashings_are_cut_to_the_shared_indices() {
        let pool = pool();
        let head = pool.head();
        let slot = head.post.slot() + 1;
        let state = advance_to_slot(&head.post, slot, &pool.config).unwrap();
        let data = attestation_data(&head.post, head.post.slot(), head.root);
        let mut conflicting = data;
        conflicting.beacon_block_root = Root::repeat_byte(0xcc);
        let indexed = |indices: &[ValidatorIndex], data| pq::IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data,
            signature: indices
                .iter()
                .map(|&index| sign_single(&head.post, data, 0, index, &pool.signers).signature)
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        };
        let slashing = pq::AttesterSlashing {
            attestation_1: indexed(&[1, 2, 3], data),
            attestation_2: indexed(&[2, 3, 4], conflicting),
        };
        let (proposers, attesters) = pack_pq_slashings(
            &state,
            Vec::new(),
            vec![slashing.clone(), slashing],
            &pool.config,
        );
        assert!(proposers.is_empty());
        assert_eq!(attesters.len(), 1, "the second copy slashes nobody");
        for attestation in [&attesters[0].attestation_1, &attesters[0].attestation_2] {
            let indices: Vec<ValidatorIndex> =
                attestation.attesting_indices.iter().copied().collect();
            assert_eq!(indices, [2, 3]);
            assert_eq!(attestation.signature.len(), 2);
        }
        let contents = Contents {
            attester_slashings: attesters,
            ..Default::default()
        };
        let (_, _, post) = unsigned_block(&head.post, slot, &pool.signers, &contents, &pool.config);
        let post = post.expect("the block is valid");
        assert!(
            [2, 3]
                .iter()
                .all(|&index| post.validator(index).unwrap().slashed)
        );
        assert!(
            [1, 4]
                .iter()
                .all(|&index| !post.validator(index).unwrap().slashed)
        );
    }

    /// The producer packs a pool of more votes than a block can carry within
    /// every signature budget, its block and envelope pass the network's
    /// checks once signed with leanXMSS, and the envelope is accepted.
    #[test]
    fn a_produced_block_stays_within_the_budgets_and_verifies() {
        let pool = pool();
        let config = &pool.config;
        let slot = pool.head().post.slot() + 1;
        let state = advance_to_slot(&pool.head().post, slot, config).unwrap();
        let candidates: Vec<pq::Attestation> = pool
            .all_votes
            .iter()
            .chain(&pool.orbit_votes)
            .chain(&pool.all_votes)
            .cloned()
            .collect();
        let packed =
            pack_pq_attestations(&state, candidates.clone(), 0, &CommitteeCache::default());
        assert!(!packed.is_empty() && packed.len() <= preset::MAX_ATTESTATIONS_IZAR);
        assert!(signatures(&packed) <= preset::max_attestation_signatures_per_block());
        let orbit: u64 = packed
            .iter()
            .map(|attestation| {
                let epoch = attestation.data.target.epoch;
                crate::beacon::helpers::pq::get_attesting_indices(
                    &state,
                    attestation,
                    &CommitteeCache::default(),
                )
                .unwrap()
                .into_iter()
                .filter(|index| in_orbit(&state, epoch, *index))
                .count() as u64
            })
            .sum();
        assert!(orbit <= preset::max_orbit_attestation_signatures_per_block());

        let proposer = get_beacon_proposer_index(&state).unwrap();
        let family = state.gloas_family().unwrap();
        let payload = gloas::ExecutionPayload {
            parent_hash: *family.latest_block_hash,
            fee_recipient: Default::default(),
            state_root: Bytes32::repeat_byte(1),
            receipts_root: Bytes32::repeat_byte(2),
            logs_bloom: crate::beacon::containers::bellatrix::LogsBloom::try_from(vec![
                0u8;
                preset::BYTES_PER_LOGS_BLOOM
            ])
            .expect("a bloom of the right length"),
            prev_randao: get_randao_mix(&state, get_current_epoch(&state)),
            block_number: slot,
            gas_limit: GAS_LIMIT,
            gas_used: 0,
            timestamp: crate::beacon::stf::bellatrix::compute_timestamp_at_slot(
                &state, slot, config,
            ),
            extra_data: Default::default(),
            base_fee_per_gas: crate::beacon::primitives::Uint256::from_u128(7),
            block_hash: ExecutionBlockHash::repeat_byte(0x77),
            transactions: Default::default(),
            withdrawals: family.payload_expected_withdrawals.clone(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: slot,
        };
        let produced = assemble_pq_block(
            &state,
            PqBlockInputs {
                randao_reveal: pool.signers.vrf_proof(proposer, slot),
                graffiti: Bytes32::repeat_byte(0x67),
                attestations: candidates,
                proposer_slashings: Vec::new(),
                attester_slashings: Vec::new(),
                parent_execution_requests: Default::default(),
                execution_payload: payload,
                blob_kzg_commitments: Vec::new(),
                execution_requests: Default::default(),
            },
            config,
            &crate::beacon::helpers::accessors::PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .expect("a produced block");
        assert_eq!(produced.block.attestation_count(), packed.len());
        assert_eq!(produced.block.payload_attestation_count(), 0);

        // Signed by its proposer, the block is the network's.
        let domain = get_domain(&state, constants::DOMAIN_BEACON_PROPOSER, None);
        let signature = pool
            .signers
            .sign(proposer, produced.block.block_root(), domain);
        let signed = produced.block.clone().into_signed_pq(signature).unwrap();
        let mut post = pool.head().post.clone();
        stf::state_transition(
            &mut post,
            &signed,
            true,
            config,
            &ExecutionEngine::valid(),
            OwnedBlockCaches::default().caches(),
        )
        .expect("the network accepts the block");
        assert_eq!(post, produced.post);

        // And its envelope, signed by the self-building proposer, reveals the
        // payload the bid commits to.
        let root = signed.message_hash_tree_root();
        let mut store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            pool.links[0].post.clone(),
            pool.links[0].block.clone(),
            config,
        )
        .expect("a PQ anchor");
        for link in &pool.links[1..] {
            import(&mut store, link, config);
        }
        tick_to(&mut store, slot, config);
        fork_choice::on_block(
            &mut store,
            signed,
            config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
        .expect("the block imports");
        let builder_domain = get_domain(&produced.post, constants::DOMAIN_BEACON_BUILDER, None);
        let message_root = produced.envelope.message_root();
        let envelope = |signer: ValidatorIndex| {
            produced
                .envelope
                .clone()
                .into_signed_pq(pool.signers.sign(signer, message_root, builder_domain))
                .unwrap()
        };
        let mut reveal = |signer: ValidatorIndex| {
            fork_choice::on_execution_payload_envelope(
                &mut store,
                &envelope(signer),
                config,
                &[],
                &ExecutionEngine::valid(),
            )
        };
        let another = (proposer + 1) % pool.signers.len() as u64;
        assert!(reveal(another).is_err(), "another validator's signature");
        reveal(proposer).expect("the proposer's envelope");
        assert!(fork_choice::is_payload_verified(&store, root));
    }

    /// A store anchored before the upgrade weighs every active validator until
    /// its clock reaches `IZAR_FORK_EPOCH`. From then on it reads the same
    /// checkpoint at the upgrade epoch, so the core of the upgraded state
    /// weighs and nobody else does, the snapshot cached before the upgrade
    /// notwithstanding, and votes for a target before it are refused.
    #[test]
    fn a_store_crossing_the_upgrade_weighs_the_core_from_the_fork_epoch() {
        use crate::beacon::containers::{electra, heze};
        use crate::beacon::heze_test_chain;

        let spe = preset::slots_per_epoch();
        let mut anchor = heze_test_chain::anchor();
        let fork_epoch = get_current_epoch(&anchor.state) + 1;
        let mut config = heze_test_chain::config().with_fork_epoch(ForkName::Pq, fork_epoch);
        config.core_size = crate::beacon::config::CoreSize(spe);
        config.orbit_size = crate::beacon::config::OrbitSize(spe / 2);
        let count = anchor.state.validator_count();
        {
            let BeaconState::Heze(inner) = &mut anchor.state else {
                unreachable!("built as heze")
            };
            for index in 0..count {
                let mut pq_data = [0x3c; 80];
                pq_data[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
                inner
                    .validator_pq_registrations
                    .push(heze::ValidatorPqRegistration {
                        validator_index: index as u64,
                        pq_data,
                        target_index: index as u64,
                        sweep_threshold: 0,
                        slot: 0,
                    });
            }
        }
        let SignedBeaconBlock::Heze(mut block) = anchor.block else {
            unreachable!("built as heze")
        };
        block.message.state_root = anchor.state.hash_tree_root();
        let root = block.message.hash_tree_root();
        let genesis_time = anchor.state.genesis_time();
        let slot_time = |slot: Slot| genesis_time + slot * config.seconds_per_slot;
        let mut store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor.state,
            SignedBeaconBlock::Heze(block),
            &config,
        )
        .expect("a heze anchor");
        let justified = store.beacon_justified_checkpoint();

        fork_choice::on_tick(&mut store, slot_time(fork_epoch * spe - 1), &config);
        let before = fork_choice::justified_balances(&store, &config).unwrap();
        assert!((0..count as u64).all(|index| before.get(index) > 0));

        fork_choice::on_tick(&mut store, slot_time(fork_epoch * spe), &config);
        let state = fork_choice::checkpoint_state(&store, &justified, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Pq);
        assert_eq!(state.slot(), fork_epoch * spe);
        let after = fork_choice::justified_balances(&store, &config).unwrap();
        for index in 0..count as u64 {
            assert_eq!(
                after.get(index) > 0,
                in_core(&state, fork_epoch, index),
                "validator {index}"
            );
        }
        assert_eq!(
            after.total_balance(),
            crate::beacon::helpers::pq::get_total_core_balance(&state).unwrap()
        );
        assert_eq!(fork_choice::get_head(&mut store, &config).unwrap(), root);

        let vote = Attestation::Gloas(gloas::Attestation {
            aggregation_bits: gloas::AggregationBits::with_length(1).unwrap(),
            data: crate::beacon::containers::AttestationData {
                slot: fork_epoch * spe - 1,
                beacon_block_root: root,
                target: justified,
                ..Default::default()
            },
            signature: Default::default(),
            committee_bits: electra::CommitteeBits::default(),
        });
        assert!(matches!(
            fork_choice::on_attestation(
                &mut store,
                &vote,
                false,
                &config,
                &CommitteeCache::default()
            ),
            Err(Error::SpecAssert("target.epoch >= IZAR_FORK_EPOCH"))
        ));
    }

    /// A chain crossing the upgrade: a heze anchor
    /// whose validators registered `signers`' leanXMSS keys and VRF roots
    /// before its finalized slot, then PQ blocks from the upgrade epoch's
    /// first slot, each signed and revealed with the registered keys, the
    /// core attesting every slot. The upgrade gives every validator its
    /// registered keys, every block verifies under them through the whole
    /// state transition, and both the chain and a fork-choice store following
    /// it justify and finalize past the upgrade.
    #[test]
    fn a_chain_crossing_the_upgrade_finalizes_on_the_registered_keys() {
        use crate::beacon::heze_test_chain;

        let spe = preset::slots_per_epoch();
        let epochs = 4;
        // The upgrade is at epoch 1 or 2, so its first slot is at most 2 * spe.
        let signers = Signers::new(heze_test_chain::VALIDATORS, 64, (2 + epochs) * spe + 2);
        let (anchor, config) = heze_anchor(&signers, spe, spe / 2);
        let fork_epoch = config.fork_epoch(ForkName::Pq);
        let fork_slot = fork_epoch * spe;
        assert_eq!(anchor.post.fork_name(), ForkName::Heze);
        assert_eq!(get_current_epoch(&anchor.post) + 1, fork_epoch);

        let first = build_block(
            &anchor.post,
            fork_slot,
            &signers,
            &Contents::default(),
            &config,
        );
        assert_eq!(first.post.fork_name(), ForkName::Pq);
        // Heze's version, then `IZAR_FORK_VERSION`.
        assert_eq!(
            first.post.fork().previous_version,
            anchor.post.fork().current_version
        );
        assert_eq!(
            first.post.fork().current_version,
            config.izar_fork_version.0
        );
        for index in 0..signers.len() as ValidatorIndex {
            let validator = first.post.pq_validator(index).unwrap();
            assert_eq!(validator.pubkey(), signers.pubkey(index), "{index}");
            assert_eq!(validator.vrf_root(), signers.vrf_root(index), "{index}");
            assert_eq!(
                validator.record().exit_epoch,
                constants::FAR_FUTURE_EPOCH,
                "{index}"
            );
        }

        let end = fork_slot + epochs * spe;
        let mut links = vec![Link {
            block: anchor.block.clone(),
            root: anchor.root,
            post: anchor.post.clone(),
        }];
        links.extend(build_chain(first, end, &signers, &config, in_core));
        verify_links(&links, &config);

        let last = &links.last().expect("a chain").post;
        assert_eq!(
            last.current_justified_checkpoint().epoch,
            fork_epoch + epochs - 1
        );
        assert_eq!(last.finalized_checkpoint().epoch, fork_epoch + epochs - 2);

        let mut store = store(&anchor, &config);
        for link in &links[1..] {
            import(&mut store, link, &config);
        }
        let finalized = store.beacon_finalized_checkpoint();
        assert_eq!(finalized.epoch, fork_epoch + epochs - 2);
        assert_eq!(
            fork_choice::get_head(&mut store, &config).unwrap(),
            links.last().expect("a chain").root
        );
    }

    /// While the justified checkpoint is still from before the upgrade, its
    /// block's state holds BLS keys alone. A leanXMSS slashing is checked
    /// against that checkpoint's state across the upgrade instead, from the
    /// moment the clock reaches the fork, so its equivocators' votes stop
    /// counting without an Izar checkpoint having to be justified first. BLS
    /// evidence, which a late heze block still carries, keeps being checked
    /// against the state that has its keys.
    #[test]
    fn a_slashing_is_checked_across_the_upgrade_from_a_justified_checkpoint_before_it() {
        use crate::beacon::bls;
        use crate::beacon::containers::electra;
        use crate::beacon::fork_choice::{AttesterSlashing, on_attester_slashing};
        use crate::beacon::helpers::misc::compute_signing_root;
        use crate::beacon::helpers::test_state::sign_for;
        use crate::beacon::heze_test_chain;
        use std::collections::HashSet;

        let spe = preset::slots_per_epoch();
        // The upgrade is at epoch 1 or 2, so its first slot is at most 2 * spe.
        let signers = Signers::new(heze_test_chain::VALIDATORS, 64, 2 * spe + 2);
        let (anchor, config) = heze_anchor(&signers, spe, spe / 2);
        let fork_slot = config.fork_epoch(ForkName::Pq) * spe;
        let mut store = store(&anchor, &config);
        let justified = store.beacon_justified_checkpoint();
        assert!(justified.epoch < config.fork_epoch(ForkName::Pq));
        assert_eq!(justified.root, anchor.root);

        // Validators 1 and 2 vote twice at the upgrade's first slot, 5 and 6
        // once each.
        let mut upgraded = anchor.post.clone();
        stf::process_slots(&mut upgraded, fork_slot, &config).unwrap();
        assert_eq!(upgraded.fork_name(), ForkName::Pq);
        let data = attestation_data(&upgraded, fork_slot, anchor.root);
        let evidence = double_vote(&upgraded, data, &signers, &[1, 2, 5], &[1, 2, 6]);
        let slashing = AttesterSlashing::Pq(evidence.clone());

        // Before the fork no state the store reads holds a leanXMSS key.
        tick_to(&mut store, fork_slot - 1, &config);
        assert!(on_attester_slashing(&mut store, &slashing, &config).is_err());
        assert!(store.equivocating_indices().is_empty());

        // At the fork the same checkpoint is justified and its block's state
        // is still heze's.
        tick_to(&mut store, fork_slot, &config);
        assert_eq!(store.beacon_justified_checkpoint(), justified);
        let block_state = store.get_state(&justified.root).unwrap().unwrap();
        assert_eq!(block_state.fork_name(), ForkName::Heze);

        // The signatures are what is checked: one bit off in one of them, and
        // nobody equivocated.
        let mut forged = evidence;
        let mut signatures: Vec<XmssSignature> =
            forged.attestation_2.signature.iter().cloned().collect();
        signatures[2].0[200] ^= 1;
        forged.attestation_2.signature = signatures.try_into().expect("as many as before");
        let forged = AttesterSlashing::Pq(forged);
        assert!(on_attester_slashing(&mut store, &forged, &config).is_err());
        assert!(store.equivocating_indices().is_empty());

        on_attester_slashing(&mut store, &slashing, &config).unwrap();
        assert_eq!(store.equivocating_indices(), HashSet::from([1, 2]));

        // A heze double vote by 3 and 4, signed with their BLS keys.
        let epoch = get_current_epoch(&anchor.post);
        let domain = get_domain(&anchor.post, constants::DOMAIN_BEACON_ATTESTER, Some(epoch));
        let half = |head: u8| {
            let data = crate::beacon::containers::AttestationData {
                slot: anchor.post.slot(),
                beacon_block_root: Root::repeat_byte(head),
                target: Checkpoint {
                    epoch,
                    root: anchor.root,
                },
                ..Default::default()
            };
            let message = compute_signing_root(data.hash_tree_root(), domain);
            let signatures = [sign_for(3, message), sign_for(4, message)];
            electra::IndexedAttestation {
                attesting_indices: vec![3u64, 4].try_into().expect("two indices"),
                data,
                signature: bls::aggregate(&signatures).expect("aggregated"),
            }
        };
        let bls_slashing = AttesterSlashing::Electra(electra::AttesterSlashing {
            attestation_1: half(1),
            attestation_2: half(2),
        });
        on_attester_slashing(&mut store, &bls_slashing, &config).unwrap();
        assert_eq!(store.equivocating_indices(), HashSet::from([1, 2, 3, 4]));
    }

    /// Only the core justifies: a chain whose core alone votes justifies and
    /// finalizes as one everyone votes on, and one whose orbit alone votes,
    /// every orbit member each epoch, justifies nothing.
    #[test]
    fn the_core_justifies_alone_and_the_orbit_never_does() {
        let config = config(core_size(), orbit_size());
        let epochs = 4;
        let end = epochs * preset::slots_per_epoch();
        let run = |attests: fn(&BeaconState, u64, ValidatorIndex) -> bool| {
            let signers = signers(epochs);
            let anchor = genesis(&signers, &config, &[]);
            let mut links = build_chain(anchor, end, &signers, &config, attests);
            links.pop().expect("a chain").post
        };
        let core_only = run(in_core);
        assert_eq!(core_only.current_justified_checkpoint().epoch, epochs - 1);
        assert_eq!(core_only.finalized_checkpoint().epoch, epochs - 2);
        let orbit_only = run(in_orbit);
        assert_eq!(orbit_only.current_justified_checkpoint().epoch, 0);
        assert_eq!(orbit_only.finalized_checkpoint().epoch, 0);
    }

    /// A node follows four epochs of a chain whose payloads are all revealed:
    /// every block builds on its parent's full payload, every envelope
    /// verifies, every slot's payload timeliness committee votes from the
    /// wire, and the store justifies and finalizes. Full parents are what run
    /// the withdrawals, so a validator with `0x01` credentials and more than
    /// 32 ETH is swept down to it.
    #[test]
    fn a_followed_chain_of_full_payloads_finalizes_with_ptc_votes() {
        let config = config(core_size(), orbit_size());
        let epochs = 4;
        let signers = signers(epochs);
        let excess = 5_000_000_000;
        let anchor = genesis(
            &signers,
            &config,
            &[(1, preset::MIN_ACTIVATION_BALANCE + excess)],
        );
        let mut store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor.post.clone(),
            anchor.block.clone(),
            &config,
        )
        .expect("a PQ anchor");
        let no_requests = pq::ExecutionRequests::default();
        let mut parent = anchor;
        for slot in 1..=epochs * preset::slots_per_epoch() {
            let (contents, on) = if slot == 1 {
                (Contents::default(), Parent::Empty)
            } else {
                let data = attestation_data(&parent.post, slot - 1, parent.root);
                let contents = Contents {
                    attestations: attestations(&parent.post, data, &signers, |_| true),
                    ..Default::default()
                };
                (contents, Parent::Full(&no_requests))
            };
            let (link, envelope) = build_revealed(
                &parent.post,
                slot,
                &signers,
                &contents,
                on,
                &no_requests,
                &config,
            );
            import(&mut store, &link, &config);
            fork_choice::on_execution_payload_envelope(
                &mut store,
                &envelope,
                &config,
                &[],
                &ExecutionEngine::valid(),
            )
            .unwrap_or_else(|error| panic!("envelope at {slot}: {error}"));

            let data = gloas::PayloadAttestationData {
                beacon_block_root: link.root,
                slot,
                payload_present: true,
                blob_data_available: true,
            };
            let domain = get_domain(
                &link.post,
                constants::DOMAIN_PTC_ATTESTER,
                Some(compute_epoch_at_slot(slot)),
            );
            let ptc = crate::beacon::helpers::gloas::get_ptc(&link.post, slot, &config).unwrap();
            let members: std::collections::BTreeSet<ValidatorIndex> = ptc.into_iter().collect();
            for member in members {
                let message = pq::PayloadAttestationMessage {
                    validator_index: member,
                    data,
                    signature: signers.sign(member, data.hash_tree_root(), domain),
                };
                fork_choice::on_pq_payload_attestation_message(&mut store, &message, &config)
                    .unwrap_or_else(|error| panic!("vote of {member} at {slot}: {error}"));
            }
            assert!(fork_choice::payload_timeliness(&store, link.root, true).unwrap());
            assert!(fork_choice::payload_data_availability(&store, link.root, true).unwrap());
            parent = link;
        }
        let head = fork_choice::get_head_node(&store, &config).expect("a head");
        assert_eq!(head.root, parent.root);
        assert_eq!(store.beacon_justified_checkpoint().epoch, epochs - 1);
        assert_eq!(store.beacon_finalized_checkpoint().epoch, epochs - 2);
        let family = parent.post.gloas_family().unwrap();
        assert!(*family.next_withdrawal_index > 0, "the sweep ran");
        let swept = parent.post.balance(1).unwrap();
        assert!(
            swept < preset::MIN_ACTIVATION_BALANCE + excess / 2,
            "validator 1 keeps {swept}"
        );
    }
}
