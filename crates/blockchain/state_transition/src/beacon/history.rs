//! Checks for finalized blocks and envelopes fetched from below the point this
//! node started from, whose states it never had: the block backfill's.
//!
//! What makes such a block canonical is its root, named as parent by a block
//! already held, and the caller checks that. A root commits to everything but
//! the signature, which the specification has a backfilling node verify as
//! well. The proposer's key comes from a recent state, since the validator
//! registry only ever grows. The builder registry does not: a slot in it is
//! given to a new builder once the old one has left with its balance, and an
//! old payload's key is then gone from every recent state
//! ([`payload_signer`]).

use crate::beacon::bls::{self, IndexedPubkey, SignatureSet, verify_signature_sets};
use crate::beacon::config::Config;
use crate::beacon::constants::{
    BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER,
};
use crate::beacon::containers::{BeaconState, SignedBeaconBlock, gloas};
use crate::beacon::execution_block_hash::compute_execution_block_hash;
use crate::beacon::gossip::envelope::bid_rules;
use crate::beacon::helpers::accessors::get_domain_from_schedule;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_signing_root};
use crate::beacon::primitives::{BlsPubkey, HashTreeRoot as _, Root};

/// Whether every one of `blocks`, each beside its own root, is signed by the
/// proposer it names. `state` is any state later than all of them.
pub fn proposer_signatures_hold(
    config: &Config,
    state: &BeaconState,
    blocks: &[(Root, SignedBeaconBlock)],
) -> bool {
    let sets: Option<Vec<SignatureSet>> = blocks
        .iter()
        .map(|(root, block)| {
            let index = block.proposer_index();
            let pubkey = state.validator(index).ok()?.pubkey;
            let epoch = compute_epoch_at_slot(block.slot());
            let domain = get_domain_from_schedule(config, state, DOMAIN_BEACON_PROPOSER, epoch);
            SignatureSet::single(
                &IndexedPubkey { index, pubkey },
                compute_signing_root(*root, domain),
                &block.signature(),
            )
        })
        .collect();
    sets.is_some_and(|sets| verify_signature_sets(&sets))
}

/// Whether `child`, the canonical block after `block`, builds on `block`'s
/// payload rather than on the one before it: whether that payload is part of
/// the chain, and so has an envelope to hold.
pub fn builds_on_payload(child: &SignedBeaconBlock, block: &gloas::BeaconBlock) -> bool {
    // Every block after a gloas block is gloas or later.
    let SignedBeaconBlock::Gloas(child) = child else {
        return false;
    };
    let child_bid = &child.message.body.signed_execution_payload_bid.message;
    let bid = &block.body.signed_execution_payload_bid.message;
    child_bid.parent_block_hash == bid.block_hash
}

/// The key `block`'s payload is signed with, or `None` when `state`, later
/// than the block, no longer has it: the builder has left and another holds
/// its index.
pub fn payload_signer(state: &BeaconState, block: &gloas::BeaconBlock) -> Option<BlsPubkey> {
    let builder = block
        .body
        .signed_execution_payload_bid
        .message
        .builder_index;
    if builder == BUILDER_INDEX_SELF_BUILD {
        return Some(state.validator(block.proposer_index).ok()?.pubkey);
    }
    let BeaconState::Gloas(state) = state else {
        return None;
    };
    // A builder bids only once its deposit is finalized, so one that joined in
    // the block's own epoch or later is not the one that bid.
    let builder = state.builders.get(builder as usize)?;
    (builder.deposit_epoch < compute_epoch_at_slot(block.slot)).then_some(builder.pubkey)
}

/// Whether `envelope` is the payload `block` committed to, signed by `signer`
/// ([`payload_signer`]).
///
/// The gossip rules that hold it to the block's bid, its block hash computed
/// from its contents, and its signature. The rules left out read the block's
/// post-state (the parent hash, the timestamp, the withdrawals) or the parent
/// payload's gas limit. The block hash commits to all of those, and the child
/// block built on that hash, which the caller has checked
/// ([`builds_on_payload`]), so the chain has already accepted them.
pub fn envelope_holds(
    config: &Config,
    state: &BeaconState,
    block: &gloas::BeaconBlock,
    signer: &BlsPubkey,
    envelope: &gloas::SignedExecutionPayloadEnvelope,
) -> bool {
    let message = &envelope.message;
    if bid_rules(block, message).is_err() {
        return false;
    }
    let computed = compute_execution_block_hash(
        &message.payload,
        message.parent_beacon_block_root,
        &message.execution_requests,
    );
    if message.payload.block_hash != computed {
        return false;
    }
    let epoch = compute_epoch_at_slot(block.slot);
    let domain = get_domain_from_schedule(config, state, DOMAIN_BEACON_BUILDER, epoch);
    let signing_root = compute_signing_root(message.hash_tree_root(), domain);
    bls::verify(signer, signing_root, &envelope.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::builder_market::test_support::gloas_state_with_builder;
    use crate::beacon::preset::slots_per_epoch;

    /// A builder that joined at epoch 3 did not sign for its index before
    /// epoch 4, and an index past the registry has no key at all.
    #[test]
    fn a_payload_signer_is_never_a_later_holder_of_the_builder_index() {
        let state = gloas_state_with_builder(2, 1, 3);
        let mut block = gloas::BeaconBlock::default();
        let signer = |block: &gloas::BeaconBlock| payload_signer(&state, block);
        block
            .body
            .signed_execution_payload_bid
            .message
            .builder_index = 2;
        block.slot = 4 * slots_per_epoch() - 1;
        assert_eq!(signer(&block), None);
        block.slot += 1;
        assert!(signer(&block).is_some());
        block
            .body
            .signed_execution_payload_bid
            .message
            .builder_index = 3;
        assert_eq!(signer(&block), None);
    }
}
