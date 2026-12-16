//! The merkle root of each field of a container, in declaration order: the
//! leaves its own `hash_tree_root` is folded up from.
//!
//! A merkle proof needs those leaves, and the derived `hash_tree_root` keeps
//! them to itself. Only the containers a light client proof descends through
//! are here.
//!
//! Each list is checked twice. Destructuring names every field, so one that is
//! added, renamed or dropped fails to compile; the order, which the compiler
//! does not check, is covered by comparing the folded root with the container's
//! own (the tests below, and the light client proof tests in the beacon state
//! transition for the states).

use super::{BeaconState, capella, deneb, electra, gloas, heze};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::lean_state_unreachable;
use crate::beacon::primitives::{HashTreeRoot as _, Root};

/// The field roots of `$value`, a `$container`.
///
/// `field as root` takes a root the caller already has instead of computing it:
/// an execution payload's is expensive, and its caller needs the same root
/// elsewhere.
macro_rules! field_roots {
    (
        $container:path = $value:expr,
        [$($field:ident $(as $root:expr)?),+ $(,)?]
    ) => {{
        let $container { $($field),+ } = $value;
        vec![$(field_roots!(@root $field $(, $root)?)),+]
    }};
    (@root $field:ident) => { $field.hash_tree_root() };
    (@root $field:ident, $root:expr) => {{
        let _ = $field;
        $root
    }};
}

/// [`field_roots!`] of a state: the 24 fields every fork from altair on starts
/// with, then the ones `$fork` adds after them.
macro_rules! state_field_roots {
    ($container:path = $value:expr, [$($tail:ident),* $(,)?]) => {
        field_roots!($container = $value, [
            genesis_time,
            genesis_validators_root,
            slot,
            fork,
            latest_block_header,
            block_roots,
            state_roots,
            historical_roots,
            eth1_data,
            eth1_data_votes,
            eth1_deposit_index,
            validators,
            balances,
            randao_mixes,
            slashings,
            previous_epoch_participation,
            current_epoch_participation,
            justification_bits,
            previous_justified_checkpoint,
            current_justified_checkpoint,
            finalized_checkpoint,
            inactivity_scores,
            current_sync_committee,
            next_sync_committee,
            $($tail),*
        ])
    };
}

impl BeaconState {
    /// Every field's root, in order, for altair and later. A heze state's
    /// are by position: its inactive positions
    /// ([`heze::BEACON_STATE_INACTIVE_FIELDS`]) are zero leaves.
    ///
    /// The tree-backed fields answer from the hashes their nodes already cache.
    /// `latest_block_header` is rooted as it stands, cached `state_root`
    /// included: a caller after the canonical state replaces that one root
    /// itself (see [`BeaconState::compute_state_root`]).
    ///
    /// Phase0 and PQ answer [`Error::UnsupportedForFork`]: nothing proves a
    /// field of a phase0 state, nor of a PQ one, which has no sync committee.
    pub fn field_roots(&self) -> Result<Vec<Root>> {
        use super::{altair, bellatrix, fulu};

        Ok(match self {
            BeaconState::Phase0(_) => {
                return Err(Error::UnsupportedForFork {
                    function: "BeaconState::field_roots",
                    fork: ForkName::Phase0,
                });
            }
            BeaconState::Altair(state) => state_field_roots!(altair::BeaconState = state, []),
            BeaconState::Bellatrix(state) => state_field_roots!(
                bellatrix::BeaconState = state,
                [latest_execution_payload_header]
            ),
            BeaconState::Capella(state) => state_field_roots!(
                capella::BeaconState = state,
                [
                    latest_execution_payload_header,
                    next_withdrawal_index,
                    next_withdrawal_validator_index,
                    historical_summaries,
                ]
            ),
            BeaconState::Deneb(state) => state_field_roots!(
                deneb::BeaconState = state,
                [
                    latest_execution_payload_header,
                    next_withdrawal_index,
                    next_withdrawal_validator_index,
                    historical_summaries,
                ]
            ),
            BeaconState::Electra(state) => state_field_roots!(
                electra::BeaconState = state,
                [
                    latest_execution_payload_header,
                    next_withdrawal_index,
                    next_withdrawal_validator_index,
                    historical_summaries,
                    deposit_requests_start_index,
                    deposit_balance_to_consume,
                    exit_balance_to_consume,
                    earliest_exit_epoch,
                    consolidation_balance_to_consume,
                    earliest_consolidation_epoch,
                    pending_deposits,
                    pending_partial_withdrawals,
                    pending_consolidations,
                ]
            ),
            BeaconState::Fulu(state) => state_field_roots!(
                fulu::BeaconState = state,
                [
                    latest_execution_payload_header,
                    next_withdrawal_index,
                    next_withdrawal_validator_index,
                    historical_summaries,
                    deposit_requests_start_index,
                    deposit_balance_to_consume,
                    exit_balance_to_consume,
                    earliest_exit_epoch,
                    consolidation_balance_to_consume,
                    earliest_consolidation_epoch,
                    pending_deposits,
                    pending_partial_withdrawals,
                    pending_consolidations,
                    proposer_lookahead,
                ]
            ),
            BeaconState::Gloas(state) => state_field_roots!(
                gloas::BeaconState = state,
                [
                    latest_block_hash,
                    next_withdrawal_index,
                    next_withdrawal_validator_index,
                    historical_summaries,
                    deposit_requests_start_index,
                    deposit_balance_to_consume,
                    exit_balance_to_consume,
                    earliest_exit_epoch,
                    consolidation_balance_to_consume,
                    earliest_consolidation_epoch,
                    pending_deposits,
                    pending_partial_withdrawals,
                    pending_consolidations,
                    proposer_lookahead,
                    builders,
                    next_withdrawal_builder_index,
                    execution_payload_availability,
                    builder_pending_payments,
                    builder_pending_withdrawals,
                    latest_execution_payload_bid,
                    payload_expected_withdrawals,
                    ptc_window,
                ]
            ),
            // Heze drops eth1_data, eth1_data_votes, eth1_deposit_index and
            // deposit_requests_start_index (EIP-8015) and appends the two
            // registration lists (EIP-8483). The four dropped positions stay
            // as inactive gaps of the progressive container, given here as
            // zero leaves, so every other field keeps gloas's position.
            BeaconState::Heze(state) => {
                let mut roots = field_roots!(
                    heze::BeaconState = state,
                    [
                        genesis_time,
                        genesis_validators_root,
                        slot,
                        fork,
                        latest_block_header,
                        block_roots,
                        state_roots,
                        historical_roots,
                        validators,
                        balances,
                        randao_mixes,
                        slashings,
                        previous_epoch_participation,
                        current_epoch_participation,
                        justification_bits,
                        previous_justified_checkpoint,
                        current_justified_checkpoint,
                        finalized_checkpoint,
                        inactivity_scores,
                        current_sync_committee,
                        next_sync_committee,
                        latest_block_hash,
                        next_withdrawal_index,
                        next_withdrawal_validator_index,
                        historical_summaries,
                        deposit_balance_to_consume,
                        exit_balance_to_consume,
                        earliest_exit_epoch,
                        consolidation_balance_to_consume,
                        earliest_consolidation_epoch,
                        pending_deposits,
                        pending_partial_withdrawals,
                        pending_consolidations,
                        proposer_lookahead,
                        builders,
                        next_withdrawal_builder_index,
                        execution_payload_availability,
                        builder_pending_payments,
                        builder_pending_withdrawals,
                        latest_execution_payload_bid,
                        payload_expected_withdrawals,
                        ptc_window,
                        validator_pq_registrations,
                        builder_pq_registrations,
                    ]
                );
                for gap in heze::BEACON_STATE_INACTIVE_FIELDS {
                    roots.insert(gap, Root::ZERO);
                }
                roots
            }
            // A PQ state has no sync committee, so no light client proof
            // descends through it.
            BeaconState::Pq(_) => {
                return Err(Error::UnsupportedForFork {
                    function: "BeaconState::field_roots",
                    fork: ForkName::Pq,
                });
            }
            BeaconState::Lean(_) => lean_state_unreachable("BeaconState::field_roots"),
        })
    }
}

impl capella::BeaconBlockBody {
    /// Every field's root, in order, with `execution_payload`'s given rather
    /// than recomputed.
    pub fn field_roots(&self, execution_payload_root: Root) -> Vec<Root> {
        field_roots!(
            capella::BeaconBlockBody = self,
            [
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload as execution_payload_root,
                bls_to_execution_changes,
            ]
        )
    }
}

impl deneb::BeaconBlockBody {
    /// Every field's root, in order, with `execution_payload`'s given rather
    /// than recomputed.
    pub fn field_roots(&self, execution_payload_root: Root) -> Vec<Root> {
        field_roots!(
            deneb::BeaconBlockBody = self,
            [
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload as execution_payload_root,
                bls_to_execution_changes,
                blob_kzg_commitments,
            ]
        )
    }
}

impl electra::BeaconBlockBody {
    /// Every field's root, in order, with `execution_payload`'s given rather
    /// than recomputed. Fulu's body too, which is this same struct.
    pub fn field_roots(&self, execution_payload_root: Root) -> Vec<Root> {
        field_roots!(
            electra::BeaconBlockBody = self,
            [
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                execution_payload as execution_payload_root,
                bls_to_execution_changes,
                blob_kzg_commitments,
                execution_requests,
            ]
        )
    }
}

impl gloas::BeaconBlockBody {
    /// Every field's root, in order, with `signed_execution_payload_bid`'s
    /// given rather than recomputed.
    pub fn field_roots(&self, signed_execution_payload_bid_root: Root) -> Vec<Root> {
        field_roots!(
            gloas::BeaconBlockBody = self,
            [
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                bls_to_execution_changes,
                signed_execution_payload_bid as signed_execution_payload_bid_root,
                payload_attestations,
                parent_execution_requests,
            ]
        )
    }
}

impl heze::BeaconBlockBody {
    /// Every position's root, in order, with `signed_execution_payload_bid`'s
    /// given rather than recomputed. The inactive positions
    /// ([`heze::BEACON_BLOCK_BODY_INACTIVE_FIELDS`], where `eth1_data` and
    /// `deposits` were) are zero leaves, so every field keeps gloas's position.
    pub fn field_roots(&self, signed_execution_payload_bid_root: Root) -> Vec<Root> {
        let mut roots = field_roots!(
            heze::BeaconBlockBody = self,
            [
                randao_reveal,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                voluntary_exits,
                sync_aggregate,
                bls_to_execution_changes,
                signed_execution_payload_bid as signed_execution_payload_bid_root,
                payload_attestations,
                parent_execution_requests,
            ]
        );
        for gap in heze::BEACON_BLOCK_BODY_INACTIVE_FIELDS {
            roots.insert(gap, Root::ZERO);
        }
        roots
    }
}

impl gloas::ExecutionPayloadBid {
    /// Every field's root, in order.
    pub fn field_roots(&self) -> Vec<Root> {
        field_roots!(
            gloas::ExecutionPayloadBid = self,
            [
                parent_block_hash,
                parent_block_root,
                block_hash,
                prev_randao,
                fee_recipient,
                gas_limit,
                builder_index,
                slot,
                value,
                execution_payment,
                blob_kzg_commitments,
                execution_requests_root,
            ]
        )
    }
}

impl capella::ExecutionPayloadHeader {
    /// Every field's root, in order.
    pub fn field_roots(&self) -> Vec<Root> {
        field_roots!(
            capella::ExecutionPayloadHeader = self,
            [
                parent_hash,
                fee_recipient,
                state_root,
                receipts_root,
                logs_bloom,
                prev_randao,
                block_number,
                gas_limit,
                gas_used,
                timestamp,
                extra_data,
                base_fee_per_gas,
                block_hash,
                transactions_root,
                withdrawals_root,
            ]
        )
    }
}

impl deneb::ExecutionPayloadHeader {
    /// Every field's root, in order.
    pub fn field_roots(&self) -> Vec<Root> {
        field_roots!(
            deneb::ExecutionPayloadHeader = self,
            [
                parent_hash,
                fee_recipient,
                state_root,
                receipts_root,
                logs_bloom,
                prev_randao,
                block_number,
                gas_limit,
                gas_used,
                timestamp,
                extra_data,
                base_fee_per_gas,
                block_hash,
                transactions_root,
                withdrawals_root,
                blob_gas_used,
                excess_blob_gas,
            ]
        )
    }
}

#[cfg(test)]
mod tests {
    use libssz_merkle::{Node, Sha2Hasher, merkleize, merkleize_progressive, mix_in_active_fields};

    use super::*;

    fn nodes(roots: Vec<Root>) -> Vec<Node> {
        roots.into_iter().map(|root| root.0).collect()
    }

    fn fixed(roots: Vec<Root>) -> Root {
        Root::from(merkleize(&Sha2Hasher, &nodes(roots), None))
    }

    fn progressive(roots: Vec<Root>) -> Root {
        progressive_with_gaps(roots, &[])
    }

    /// A progressive container whose positions in `gaps` are inactive.
    fn progressive_with_gaps(roots: Vec<Root>, gaps: &[usize]) -> Root {
        let active: Vec<bool> = (0..roots.len())
            .map(|position| !gaps.contains(&position))
            .collect();
        let root = merkleize_progressive(&Sha2Hasher, &nodes(roots));
        Root::from(mix_in_active_fields(&Sha2Hasher, &root, &active))
    }

    /// A header with no two fields alike, so a swapped pair changes the root.
    fn header() -> deneb::ExecutionPayloadHeader {
        deneb::ExecutionPayloadHeader {
            parent_hash: Root::repeat_byte(1),
            fee_recipient: [2; 20].into(),
            state_root: Root::repeat_byte(3),
            receipts_root: Root::repeat_byte(4),
            logs_bloom: vec![5; crate::beacon::preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .unwrap(),
            prev_randao: Root::repeat_byte(6),
            block_number: 7,
            gas_limit: 8,
            gas_used: 9,
            timestamp: 10,
            extra_data: vec![11; 3].try_into().unwrap(),
            base_fee_per_gas: 12u64.into(),
            block_hash: Root::repeat_byte(13),
            transactions_root: Root::repeat_byte(14),
            withdrawals_root: Root::repeat_byte(15),
            blob_gas_used: 16,
            excess_blob_gas: 17,
        }
    }

    #[test]
    fn a_header_folds_up_from_its_field_roots() {
        let deneb = header();
        assert_eq!(fixed(deneb.field_roots()), deneb.hash_tree_root());

        let capella = capella::ExecutionPayloadHeader {
            parent_hash: deneb.parent_hash,
            fee_recipient: deneb.fee_recipient,
            state_root: deneb.state_root,
            receipts_root: deneb.receipts_root,
            logs_bloom: deneb.logs_bloom,
            prev_randao: deneb.prev_randao,
            block_number: deneb.block_number,
            gas_limit: deneb.gas_limit,
            gas_used: deneb.gas_used,
            timestamp: deneb.timestamp,
            extra_data: deneb.extra_data,
            base_fee_per_gas: deneb.base_fee_per_gas,
            block_hash: deneb.block_hash,
            transactions_root: deneb.transactions_root,
            withdrawals_root: deneb.withdrawals_root,
        };
        assert_eq!(fixed(capella.field_roots()), capella.hash_tree_root());
    }

    #[test]
    fn a_bid_folds_up_from_its_field_roots() {
        let bid = gloas::ExecutionPayloadBid {
            parent_block_hash: Root::repeat_byte(1),
            parent_block_root: Root::repeat_byte(2),
            block_hash: Root::repeat_byte(3),
            prev_randao: Root::repeat_byte(4),
            fee_recipient: [5; 20].into(),
            gas_limit: 6,
            builder_index: 7,
            slot: 8,
            value: 9,
            execution_payment: 10,
            blob_kzg_commitments: vec![Default::default(); 2].try_into().unwrap(),
            execution_requests_root: Root::repeat_byte(12),
        };
        assert_eq!(progressive(bid.field_roots()), bid.hash_tree_root());
    }

    /// The fields set here are the ones whose empty values would merkleize
    /// alike: the byte vectors, and one list of each body.
    #[test]
    fn a_body_folds_up_from_its_field_roots() {
        let randao_reveal = crate::beacon::primitives::BlsSignature([1; 96]);
        let graffiti = Root::repeat_byte(2);

        let mut capella = capella::BeaconBlockBody::empty();
        capella.randao_reveal = randao_reveal;
        capella.graffiti = graffiti;
        capella.voluntary_exits = vec![Default::default()].try_into().unwrap();
        let payload_root = capella.execution_payload.hash_tree_root();
        assert_eq!(
            fixed(capella.field_roots(payload_root)),
            capella.hash_tree_root()
        );

        let mut deneb = deneb::BeaconBlockBody::empty();
        deneb.randao_reveal = randao_reveal;
        deneb.graffiti = graffiti;
        deneb.blob_kzg_commitments = vec![Default::default()].try_into().unwrap();
        let payload_root = deneb.execution_payload.hash_tree_root();
        assert_eq!(
            fixed(deneb.field_roots(payload_root)),
            deneb.hash_tree_root()
        );

        let mut electra = electra::BeaconBlockBody::empty();
        electra.randao_reveal = randao_reveal;
        electra.graffiti = graffiti;
        electra.blob_kzg_commitments = vec![Default::default()].try_into().unwrap();
        let payload_root = electra.execution_payload.hash_tree_root();
        assert_eq!(
            fixed(electra.field_roots(payload_root)),
            electra.hash_tree_root()
        );

        let mut gloas = gloas::BeaconBlockBody::empty();
        gloas.randao_reveal = randao_reveal;
        gloas.graffiti = graffiti;
        gloas.signed_execution_payload_bid.message.block_hash = Root::repeat_byte(3);
        gloas.voluntary_exits = vec![Default::default()].try_into().unwrap();
        let bid_root = gloas.signed_execution_payload_bid.hash_tree_root();
        assert_eq!(
            progressive(gloas.field_roots(bid_root)),
            gloas.hash_tree_root()
        );

        let mut heze = heze::BeaconBlockBody::empty();
        heze.randao_reveal = randao_reveal;
        heze.graffiti = graffiti;
        heze.signed_execution_payload_bid.message.block_hash = Root::repeat_byte(3);
        heze.voluntary_exits = vec![Default::default()].try_into().unwrap();
        let bid_root = heze.signed_execution_payload_bid.hash_tree_root();
        let roots = heze.field_roots(bid_root);
        assert_eq!(roots.len(), 13, "every position, the inactive ones too");
        assert_eq!(
            progressive_with_gaps(roots, &heze::BEACON_BLOCK_BODY_INACTIVE_FIELDS),
            heze.hash_tree_root()
        );
    }
}
