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
//! ([`payload_signer`]). The specification has such an envelope stored and
//! served as it came: what makes the payload the chain's is its block hash.

use crate::beacon::bls::{self, IndexedPubkey, SignatureSet, verify_signature_sets};
use crate::beacon::config::Config;
use crate::beacon::constants::{
    BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER,
};
use crate::beacon::containers::{BeaconState, DataColumnSidecar, SignedBeaconBlock, gloas};
use crate::beacon::execution_block_hash::compute_execution_block_hash;
use crate::beacon::fork_choice::{self, ColumnCells};
use crate::beacon::gossip::column::KZG_BATCH_COLUMNS;
use crate::beacon::gossip::envelope::bid_rules;
use crate::beacon::helpers::accessors::get_domain_from_schedule;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_signing_root};
use crate::beacon::lean_boundary::lean_block_unreachable;
use crate::beacon::primitives::{BlsPubkey, HashTreeRoot as _, KzgCommitment, Root};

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
/// The specification's `verify_backfilled_execution_payload_envelope`, with
/// the child's side of it checked by the caller ([`builds_on_payload`]): the
/// envelope matches the block and its bid, and its block hash is the one its
/// contents give. What gossip checks besides (the timestamp, the withdrawals,
/// the parent payload's gas limit) the block hash commits to, and the chain
/// has built on that hash.
///
/// Then `verify_backfilled_execution_payload_envelope_signature`. With no
/// `signer` there is no key to check against, and the specification accepts
/// the envelope on the rules above.
pub fn envelope_holds(
    config: &Config,
    state: &BeaconState,
    block: &gloas::BeaconBlock,
    signer: Option<&BlsPubkey>,
    envelope: &gloas::SignedExecutionPayloadEnvelope,
) -> bool {
    let message = &envelope.message;
    let bid = &block.body.signed_execution_payload_bid.message;
    if bid_rules(block, message).is_err()
        || message.beacon_block_root != block.hash_tree_root()
        || message.payload.parent_hash != bid.parent_block_hash
    {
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
    let Some(signer) = signer else {
        return true;
    };
    let epoch = compute_epoch_at_slot(block.slot);
    let domain = get_domain_from_schedule(config, state, DOMAIN_BEACON_BUILDER, epoch);
    let signing_root = compute_signing_root(message.hash_tree_root(), domain);
    bls::verify(signer, signing_root, &envelope.signature)
}

/// The blob commitments `block` makes, in its body or, from gloas on, its bid.
/// Empty before fulu, whose blocks have no columns.
pub fn blob_commitments(block: &SignedBeaconBlock) -> &[KzgCommitment] {
    match block {
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_) => &[],
        SignedBeaconBlock::Fulu(block) => &block.message.body.blob_kzg_commitments,
        SignedBeaconBlock::Gloas(block) => {
            let bid = &block.message.body.signed_execution_payload_bid.message;
            &bid.blob_kzg_commitments
        }
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("history::blob_commitments"),
    }
}

/// Whether every one of `sidecars` is a column of `block`, whose root is
/// `root` and whose signature was verified.
///
/// The specification's three checks for a column asked for by range, with the
/// block at hand in place of its parent's state: a fulu sidecar carries the
/// block's own signed header, its commitments with a proof that they are the
/// block's, and cells that match them; a gloas one names the block, whose bid
/// has the commitments. The proofs go in batches, one block's at a time.
pub fn columns_hold(
    config: &Config,
    block: &SignedBeaconBlock,
    root: Root,
    sidecars: &[DataColumnSidecar],
) -> bool {
    let commitments = blob_commitments(block);
    let belongs = |sidecar: &DataColumnSidecar| match sidecar {
        DataColumnSidecar::Fulu(sidecar) => {
            matches!(block, SignedBeaconBlock::Fulu(_))
                && sidecar.signed_block_header.signature == block.signature()
                && sidecar.signed_block_header.message.hash_tree_root() == root
                && sidecar.kzg_commitments[..] == *commitments
                && fork_choice::verify_data_column_sidecar(sidecar, config)
                && fork_choice::verify_data_column_sidecar_inclusion_proof(sidecar)
        }
        DataColumnSidecar::Gloas(sidecar) => {
            matches!(block, SignedBeaconBlock::Gloas(_))
                && sidecar.beacon_block_root == root
                && sidecar.slot == block.slot()
                && fork_choice::gloas_verify_data_column_sidecar(sidecar, commitments)
        }
    };
    if !sidecars.iter().all(belongs) {
        return false;
    }
    sidecars.chunks(KZG_BATCH_COLUMNS).all(|sidecars| {
        let columns: Vec<ColumnCells<'_>> = sidecars
            .iter()
            .map(|sidecar| match sidecar {
                DataColumnSidecar::Fulu(sidecar) => ColumnCells {
                    index: sidecar.index,
                    column: &sidecar.column,
                    commitments,
                    proofs: &sidecar.kzg_proofs,
                },
                DataColumnSidecar::Gloas(sidecar) => ColumnCells {
                    index: sidecar.index,
                    column: &sidecar.column,
                    commitments,
                    proofs: &sidecar.kzg_proofs,
                },
            })
            .collect();
        matches!(fork_choice::verify_column_cells_batch(&columns), Ok(true))
    })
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
