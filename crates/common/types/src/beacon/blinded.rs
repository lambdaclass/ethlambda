//! Blinded forms of stored beacon blocks: each fork's block with its execution
//! payload replaced by that payload's header, as
//! `GET /eth/v1/beacon/blinded_blocks/{block_id}` serves them.
//!
//! A header's root is the root of the payload it summarizes (the lists are
//! replaced by their own roots), so a blinded block's root, and its body's,
//! equal the full block's. That equality is what the containers here are
//! checked against. Phase0 and altair blocks carry no payload and are served
//! as they are; electra and fulu reuse the builder API's
//! [`crate::beacon::builder::SignedBlindedBeaconBlock`], whose shape is the
//! consensus one for both. Gloas has no blinded form: its block commits to a
//! bid and never carries a payload.

use libssz::SszEncode as _;
use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::SszList;

use crate::beacon::containers::{
    SignedBeaconBlock,
    altair::SyncAggregate,
    bellatrix, capella, deneb,
    phase0::{Attestation, AttesterSlashing},
    shared::{Deposit, Eth1Data, ProposerSlashing, SignedVoluntaryExit},
};
use crate::beacon::fork::ForkName;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsSignature, Bytes32, HashTreeRoot as _, Root, Slot, ValidatorIndex,
};

/// The header the state caches for a bellatrix payload: every field copied,
/// `transactions` replaced by its root.
impl From<&bellatrix::ExecutionPayload> for bellatrix::ExecutionPayloadHeader {
    fn from(payload: &bellatrix::ExecutionPayload) -> Self {
        Self {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom.clone(),
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.clone(),
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions_root: payload.transactions.hash_tree_root(),
        }
    }
}

/// The header the state caches for a capella payload: every field copied,
/// the two lists replaced by their roots.
impl From<&capella::ExecutionPayload> for capella::ExecutionPayloadHeader {
    fn from(payload: &capella::ExecutionPayload) -> Self {
        Self {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom.clone(),
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.clone(),
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions_root: payload.transactions.hash_tree_root(),
            withdrawals_root: payload.withdrawals.hash_tree_root(),
        }
    }
}

/// Bellatrix's blinded body: its body with the payload's header in its place.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
pub struct BellatrixBlindedBeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: SszList<ProposerSlashing, { preset::MAX_PROPOSER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: SszList<AttesterSlashing, { preset::MAX_ATTESTER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: SszList<Attestation, { preset::MAX_ATTESTATIONS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub deposits: SszList<Deposit, { preset::MAX_DEPOSITS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: SszList<SignedVoluntaryExit, { preset::MAX_VOLUNTARY_EXITS }>,
    pub sync_aggregate: SyncAggregate,
    pub execution_payload_header: bellatrix::ExecutionPayloadHeader,
}

/// Capella's blinded body.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
pub struct CapellaBlindedBeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: SszList<ProposerSlashing, { preset::MAX_PROPOSER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: SszList<AttesterSlashing, { preset::MAX_ATTESTER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: SszList<Attestation, { preset::MAX_ATTESTATIONS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub deposits: SszList<Deposit, { preset::MAX_DEPOSITS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: SszList<SignedVoluntaryExit, { preset::MAX_VOLUNTARY_EXITS }>,
    pub sync_aggregate: SyncAggregate,
    pub execution_payload_header: capella::ExecutionPayloadHeader,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub bls_to_execution_changes:
        SszList<capella::SignedBLSToExecutionChange, { preset::MAX_BLS_TO_EXECUTION_CHANGES }>,
}

/// Deneb's blinded body.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
pub struct DenebBlindedBeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: SszList<ProposerSlashing, { preset::MAX_PROPOSER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: SszList<AttesterSlashing, { preset::MAX_ATTESTER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: SszList<Attestation, { preset::MAX_ATTESTATIONS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub deposits: SszList<Deposit, { preset::MAX_DEPOSITS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: SszList<SignedVoluntaryExit, { preset::MAX_VOLUNTARY_EXITS }>,
    pub sync_aggregate: SyncAggregate,
    pub execution_payload_header: deneb::ExecutionPayloadHeader,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub bls_to_execution_changes:
        SszList<capella::SignedBLSToExecutionChange, { preset::MAX_BLS_TO_EXECUTION_CHANGES }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub blob_kzg_commitments: deneb::KzgCommitments,
}

/// Stamps out one fork's blinded block and signed blinded block around its
/// blinded body. Concrete types rather than one generic pair: the SSZ derives
/// take no type parameters.
macro_rules! blinded_block_types {
    ($block:ident, $signed:ident, $body:ty) => {
        /// A block around this fork's blinded body.
        #[derive(
            Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot,
        )]
        pub struct $block {
            #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
            pub slot: Slot,
            #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
            pub proposer_index: ValidatorIndex,
            pub parent_root: Root,
            pub state_root: Root,
            pub body: $body,
        }

        /// This fork's blinded block with the full block's signature, which
        /// signs the same root.
        #[derive(
            Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot,
        )]
        pub struct $signed {
            pub message: $block,
            pub signature: BlsSignature,
        }
    };
}

blinded_block_types!(
    BellatrixBlindedBeaconBlock,
    BellatrixSignedBlindedBeaconBlock,
    BellatrixBlindedBeaconBlockBody
);
blinded_block_types!(
    CapellaBlindedBeaconBlock,
    CapellaSignedBlindedBeaconBlock,
    CapellaBlindedBeaconBlockBody
);
blinded_block_types!(
    DenebBlindedBeaconBlock,
    DenebSignedBlindedBeaconBlock,
    DenebBlindedBeaconBlockBody
);

/// A stored block in the form the blinded-block endpoint serves it.
#[derive(Debug, Clone, PartialEq)]
pub enum BlindedBlock {
    /// A phase0 or altair block, which has no payload to blind.
    Unblinded(SignedBeaconBlock),
    Bellatrix(BellatrixSignedBlindedBeaconBlock),
    Capella(CapellaSignedBlindedBeaconBlock),
    Deneb(DenebSignedBlindedBeaconBlock),
    /// An electra block.
    Electra(crate::beacon::builder::SignedBlindedBeaconBlock),
    /// A fulu block, the same shape as electra's.
    Fulu(crate::beacon::builder::SignedBlindedBeaconBlock),
}

impl BlindedBlock {
    /// `block`'s blinded form, or `None` for a gloas, heze or PQ (or lean) block,
    /// which has none.
    pub fn of(block: &SignedBeaconBlock) -> Option<Self> {
        Some(match block {
            SignedBeaconBlock::Phase0(_) | SignedBeaconBlock::Altair(_) => {
                Self::Unblinded(block.clone())
            }
            SignedBeaconBlock::Bellatrix(signed) => {
                let block = &signed.message;
                let body = &block.body;
                Self::Bellatrix(BellatrixSignedBlindedBeaconBlock {
                    message: BellatrixBlindedBeaconBlock {
                        slot: block.slot,
                        proposer_index: block.proposer_index,
                        parent_root: block.parent_root,
                        state_root: block.state_root,
                        body: BellatrixBlindedBeaconBlockBody {
                            randao_reveal: body.randao_reveal,
                            eth1_data: body.eth1_data.clone(),
                            graffiti: body.graffiti,
                            proposer_slashings: body.proposer_slashings.clone(),
                            attester_slashings: body.attester_slashings.clone(),
                            attestations: body.attestations.clone(),
                            deposits: body.deposits.clone(),
                            voluntary_exits: body.voluntary_exits.clone(),
                            sync_aggregate: body.sync_aggregate.clone(),
                            execution_payload_header: (&body.execution_payload).into(),
                        },
                    },
                    signature: signed.signature,
                })
            }
            SignedBeaconBlock::Capella(signed) => {
                let block = &signed.message;
                let body = &block.body;
                Self::Capella(CapellaSignedBlindedBeaconBlock {
                    message: CapellaBlindedBeaconBlock {
                        slot: block.slot,
                        proposer_index: block.proposer_index,
                        parent_root: block.parent_root,
                        state_root: block.state_root,
                        body: CapellaBlindedBeaconBlockBody {
                            randao_reveal: body.randao_reveal,
                            eth1_data: body.eth1_data.clone(),
                            graffiti: body.graffiti,
                            proposer_slashings: body.proposer_slashings.clone(),
                            attester_slashings: body.attester_slashings.clone(),
                            attestations: body.attestations.clone(),
                            deposits: body.deposits.clone(),
                            voluntary_exits: body.voluntary_exits.clone(),
                            sync_aggregate: body.sync_aggregate.clone(),
                            execution_payload_header: (&body.execution_payload).into(),
                            bls_to_execution_changes: body.bls_to_execution_changes.clone(),
                        },
                    },
                    signature: signed.signature,
                })
            }
            SignedBeaconBlock::Deneb(signed) => {
                let block = &signed.message;
                let body = &block.body;
                Self::Deneb(DenebSignedBlindedBeaconBlock {
                    message: DenebBlindedBeaconBlock {
                        slot: block.slot,
                        proposer_index: block.proposer_index,
                        parent_root: block.parent_root,
                        state_root: block.state_root,
                        body: DenebBlindedBeaconBlockBody {
                            randao_reveal: body.randao_reveal,
                            eth1_data: body.eth1_data.clone(),
                            graffiti: body.graffiti,
                            proposer_slashings: body.proposer_slashings.clone(),
                            attester_slashings: body.attester_slashings.clone(),
                            attestations: body.attestations.clone(),
                            deposits: body.deposits.clone(),
                            voluntary_exits: body.voluntary_exits.clone(),
                            sync_aggregate: body.sync_aggregate.clone(),
                            execution_payload_header: (&body.execution_payload).into(),
                            bls_to_execution_changes: body.bls_to_execution_changes.clone(),
                            blob_kzg_commitments: body.blob_kzg_commitments.clone(),
                        },
                    },
                    signature: signed.signature,
                })
            }
            SignedBeaconBlock::Electra(signed) => Self::Electra(blind_electra(signed)),
            SignedBeaconBlock::Fulu(signed) => Self::Fulu(blind_electra(signed)),
            SignedBeaconBlock::Gloas(_)
            | SignedBeaconBlock::Heze(_)
            | SignedBeaconBlock::Pq(_)
            | SignedBeaconBlock::Lean(_) => {
                return None;
            }
        })
    }

    /// The fork the block belongs to.
    pub fn fork_name(&self) -> ForkName {
        match self {
            Self::Unblinded(block) => block.fork_name(),
            Self::Bellatrix(_) => ForkName::Bellatrix,
            Self::Capella(_) => ForkName::Capella,
            Self::Deneb(_) => ForkName::Deneb,
            Self::Electra(_) => ForkName::Electra,
            Self::Fulu(_) => ForkName::Fulu,
        }
    }

    /// The block message's root, which is the full block's.
    pub fn message_hash_tree_root(&self) -> Root {
        match self {
            Self::Unblinded(block) => block.message_hash_tree_root(),
            Self::Bellatrix(block) => block.message.hash_tree_root(),
            Self::Capella(block) => block.message.hash_tree_root(),
            Self::Deneb(block) => block.message.hash_tree_root(),
            Self::Electra(block) | Self::Fulu(block) => block.message.hash_tree_root(),
        }
    }

    /// The signed blinded block's SSZ encoding.
    pub fn to_ssz(&self) -> Vec<u8> {
        match self {
            Self::Unblinded(block) => block.to_ssz(),
            Self::Bellatrix(block) => block.to_ssz(),
            Self::Capella(block) => block.to_ssz(),
            Self::Deneb(block) => block.to_ssz(),
            Self::Electra(block) | Self::Fulu(block) => block.to_ssz(),
        }
    }
}

impl serde::Serialize for BlindedBlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unblinded(block) => block.serialize(serializer),
            Self::Bellatrix(block) => block.serialize(serializer),
            Self::Capella(block) => block.serialize(serializer),
            Self::Deneb(block) => block.serialize(serializer),
            Self::Electra(block) | Self::Fulu(block) => block.serialize(serializer),
        }
    }
}

fn blind_electra(
    signed: &crate::beacon::containers::electra::SignedBeaconBlock,
) -> crate::beacon::builder::SignedBlindedBeaconBlock {
    crate::beacon::builder::SignedBlindedBeaconBlock {
        message: signed.message.clone().into(),
        signature: signed.signature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::containers::{electra, phase0};
    use crate::beacon::primitives::ExecutionBlockHash;

    fn bellatrix_block() -> SignedBeaconBlock {
        let mut body = bellatrix::BeaconBlockBody::empty();
        body.execution_payload.block_hash = ExecutionBlockHash::repeat_byte(7);
        body.execution_payload.gas_limit = 30_000_000;
        body.graffiti = Bytes32::repeat_byte(3);
        SignedBeaconBlock::Bellatrix(bellatrix::SignedBeaconBlock {
            message: bellatrix::BeaconBlock {
                slot: 11,
                proposer_index: 4,
                parent_root: Root::repeat_byte(1),
                state_root: Root::repeat_byte(2),
                body,
            },
            signature: BlsSignature::default(),
        })
    }

    fn capella_block() -> SignedBeaconBlock {
        let mut body = capella::BeaconBlockBody::empty();
        body.execution_payload.block_hash = ExecutionBlockHash::repeat_byte(8);
        body.execution_payload.withdrawals = vec![capella::Withdrawal {
            index: 1,
            validator_index: 2,
            address: Default::default(),
            amount: 3,
        }]
        .try_into()
        .unwrap();
        SignedBeaconBlock::Capella(capella::SignedBeaconBlock {
            message: capella::BeaconBlock {
                slot: 12,
                proposer_index: 5,
                parent_root: Root::repeat_byte(1),
                state_root: Root::repeat_byte(2),
                body,
            },
            signature: BlsSignature::default(),
        })
    }

    fn deneb_block() -> SignedBeaconBlock {
        let mut body = deneb::BeaconBlockBody::empty();
        body.execution_payload.block_hash = ExecutionBlockHash::repeat_byte(9);
        body.blob_kzg_commitments = vec![Default::default(); 2].try_into().unwrap();
        SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
            message: deneb::BeaconBlock {
                slot: 13,
                proposer_index: 6,
                parent_root: Root::repeat_byte(1),
                state_root: Root::repeat_byte(2),
                body,
            },
            signature: BlsSignature::default(),
        })
    }

    fn electra_block(fulu: bool) -> SignedBeaconBlock {
        let mut body = electra::BeaconBlockBody::empty();
        body.execution_payload.block_hash = ExecutionBlockHash::repeat_byte(10);
        let signed = electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: 14,
                proposer_index: 7,
                parent_root: Root::repeat_byte(1),
                state_root: Root::repeat_byte(2),
                body,
            },
            signature: BlsSignature::default(),
        };
        if fulu {
            SignedBeaconBlock::Fulu(signed)
        } else {
            SignedBeaconBlock::Electra(signed)
        }
    }

    /// Every blinded form keeps the full block's root, which is the property
    /// a blinded block is defined by.
    #[test]
    fn every_blinded_block_keeps_the_full_blocks_root() {
        for block in [
            bellatrix_block(),
            capella_block(),
            deneb_block(),
            electra_block(false),
            electra_block(true),
        ] {
            let blinded = BlindedBlock::of(&block).expect("blindable");
            assert_eq!(blinded.fork_name(), block.fork_name());
            assert_eq!(
                blinded.message_hash_tree_root(),
                block.message_hash_tree_root(),
                "{}",
                block.fork_name()
            );
            assert_ne!(blinded.to_ssz(), block.to_ssz(), "the payload is gone");
        }
    }

    #[test]
    fn a_header_keeps_its_payloads_root() {
        let SignedBeaconBlock::Capella(block) = capella_block() else {
            unreachable!()
        };
        let payload = &block.message.body.execution_payload;
        let header = capella::ExecutionPayloadHeader::from(payload);
        assert_eq!(header.hash_tree_root(), payload.hash_tree_root());
        assert_eq!(
            header.withdrawals_root,
            payload.withdrawals.hash_tree_root()
        );
    }

    #[test]
    fn phase0_is_served_as_is_and_gloas_has_no_blinded_form() {
        let phase0 = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot: 1,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: phase0::BeaconBlockBody::default(),
            },
            signature: BlsSignature::default(),
        });
        let blinded = BlindedBlock::of(&phase0).unwrap();
        assert_eq!(blinded.to_ssz(), phase0.to_ssz());
        let gloas = SignedBeaconBlock::Gloas(crate::beacon::containers::gloas::SignedBeaconBlock {
            message: crate::beacon::containers::gloas::BeaconBlock {
                slot: 1,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: Default::default(),
            },
            signature: BlsSignature::default(),
        });
        assert!(BlindedBlock::of(&gloas).is_none());
    }
}
