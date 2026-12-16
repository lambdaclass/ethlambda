//! What a proposer of a gloas-family fork signs, before it is signed: the
//! block and the payload envelope, each as its own fork's container.
//!
//! Gloas and heze each define a `BeaconBlock` and an `ExecutionPayloadEnvelope`
//! (heze's body has no `eth1_data` or `deposits`, and its execution requests
//! carry two more lists), so the bytes of one are not the other's, and
//! nothing in them says which they are. [`ProposedBlock`] and
//! [`ExecutionPayloadEnvelope`] tag the value with its fork, the way
//! [`SignedBeaconBlock`] and [`SignedExecutionPayloadEnvelope`] tag the signed
//! ones, so block production, the Beacon API and the validator client carry
//! one type whichever fork the slot is in. The fork comes from the slot (the
//! state the block was built on, or `Eth-Consensus-Version`).
//!
//! Both read through accessors for what the two forks share, which is
//! everything but the fields above.

use libssz::{SszDecode as _, SszEncode as _};

use super::{SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas, heze};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::primitives::{
    BlsSignature, Bytes32, HashTreeRoot as _, Root, Slot, ValidatorIndex,
};

/// The fork's own container for `fork`, or the error a fork without bids and
/// envelopes answers with: the fork comes off the wire or out of a header.
macro_rules! decode_for_fork {
    ($fork:expr, $function:literal, |$module:ident, $variant:ident| $decode:expr) => {
        match $fork {
            ForkName::Gloas => {
                use gloas as $module;
                let $variant = Self::Gloas;
                $decode
            }
            ForkName::Heze => {
                use heze as $module;
                let $variant = Self::Heze;
                $decode
            }
            // The feature forks propose through their own flows (PQ's
            // `pq_blocks`), never through these containers.
            fork @ (ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Eip8483
            | ForkName::Pq
            | ForkName::Lean) => Err(Error::UnsupportedForFork {
                function: $function,
                fork,
            }),
        }
    };
}

/// An unsigned block of a fork whose blocks commit to a bid.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub enum ProposedBlock {
    Gloas(gloas::BeaconBlock),
    Heze(heze::BeaconBlock),
}

macro_rules! dispatch_block {
    ($block:expr, |$inner:ident| $body:expr) => {
        match $block {
            ProposedBlock::Gloas($inner) => $body,
            ProposedBlock::Heze($inner) => $body,
        }
    };
}

impl ProposedBlock {
    /// The fork whose container this is.
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
        }
    }

    /// Decodes `fork`'s block. A fork before gloas is an error, not a panic.
    pub fn from_ssz(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        decode_for_fork!(fork, "ProposedBlock", |module, variant| Ok(variant(
            module::BeaconBlock::from_ssz_bytes(bytes)?
        )))
    }

    /// [`Self::from_ssz`] for a self-describing format: `fork`'s block out of
    /// `deserializer` (a `serde_json::Value`, say). A fork before gloas is
    /// the deserializer's custom error.
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        fork: ForkName,
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use serde::Deserialize as _;
        match fork {
            ForkName::Gloas => gloas::BeaconBlock::deserialize(deserializer).map(Self::Gloas),
            ForkName::Heze => heze::BeaconBlock::deserialize(deserializer).map(Self::Heze),
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Eip8483
            | ForkName::Pq
            | ForkName::Lean => Err(serde::de::Error::custom(format_args!(
                "fork {} has no bid-carrying block",
                fork.as_str()
            ))),
        }
    }

    pub fn to_ssz(&self) -> Vec<u8> {
        dispatch_block!(self, |block| block.to_ssz())
    }

    pub fn slot(&self) -> Slot {
        dispatch_block!(self, |block| block.slot)
    }

    pub fn proposer_index(&self) -> ValidatorIndex {
        dispatch_block!(self, |block| block.proposer_index)
    }

    pub fn parent_root(&self) -> Root {
        dispatch_block!(self, |block| block.parent_root)
    }

    pub fn state_root(&self) -> Root {
        dispatch_block!(self, |block| block.state_root)
    }

    /// The block's own root, which its proposer signs.
    pub fn block_root(&self) -> Root {
        dispatch_block!(self, |block| block.hash_tree_root())
    }

    /// The root of the body, for a block header.
    pub fn body_root(&self) -> Root {
        dispatch_block!(self, |block| block.body.hash_tree_root())
    }

    pub fn graffiti(&self) -> Bytes32 {
        dispatch_block!(self, |block| block.body.graffiti)
    }

    pub fn randao_reveal(&self) -> BlsSignature {
        dispatch_block!(self, |block| block.body.randao_reveal)
    }

    /// The bid the body commits to, which both forks carry.
    pub fn signed_bid(&self) -> &gloas::SignedExecutionPayloadBid {
        dispatch_block!(self, |block| &block.body.signed_execution_payload_bid)
    }

    pub fn attestation_count(&self) -> usize {
        dispatch_block!(self, |block| block.body.attestations.len())
    }

    pub fn payload_attestation_count(&self) -> usize {
        dispatch_block!(self, |block| block.body.payload_attestations.len())
    }

    /// The block under `signature`, as the fork-tagged signed block.
    pub fn into_signed(self, signature: BlsSignature) -> SignedBeaconBlock {
        match self {
            Self::Gloas(message) => {
                SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock { message, signature })
            }
            Self::Heze(message) => {
                SignedBeaconBlock::Heze(heze::SignedBeaconBlock { message, signature })
            }
        }
    }

    /// The gloas block this is, if it is one.
    pub fn as_gloas(&self) -> Option<&gloas::BeaconBlock> {
        match self {
            Self::Gloas(block) => Some(block),
            Self::Heze(_) => None,
        }
    }

    /// The heze block this is, if it is one.
    pub fn as_heze(&self) -> Option<&heze::BeaconBlock> {
        match self {
            Self::Heze(block) => Some(block),
            Self::Gloas(_) => None,
        }
    }
}

impl From<gloas::BeaconBlock> for ProposedBlock {
    fn from(block: gloas::BeaconBlock) -> Self {
        Self::Gloas(block)
    }
}

impl From<heze::BeaconBlock> for ProposedBlock {
    fn from(block: heze::BeaconBlock) -> Self {
        Self::Heze(block)
    }
}

impl SignedBeaconBlock {
    /// The unsigned block and its signature, for a gloas or heze block;
    /// `None` for a fork whose blocks carry their payload, and for the
    /// feature forks, which propose through their own flows.
    pub fn into_proposed(self) -> Option<(ProposedBlock, BlsSignature)> {
        match self {
            Self::Gloas(block) => Some((ProposedBlock::Gloas(block.message), block.signature)),
            Self::Heze(block) => Some((ProposedBlock::Heze(block.message), block.signature)),
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_)
            | Self::Eip8483(_)
            | Self::Pq(_)
            | Self::Lean(_) => None,
        }
    }
}

/// An unsigned execution payload envelope, as its block's fork's container.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub enum ExecutionPayloadEnvelope {
    Gloas(gloas::ExecutionPayloadEnvelope),
    Heze(heze::ExecutionPayloadEnvelope),
}

macro_rules! dispatch_unsigned_envelope {
    ($envelope:expr, |$inner:ident| $body:expr) => {
        match $envelope {
            ExecutionPayloadEnvelope::Gloas($inner) => $body,
            ExecutionPayloadEnvelope::Heze($inner) => $body,
        }
    };
}

impl ExecutionPayloadEnvelope {
    /// The fork whose container this is.
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
        }
    }

    /// Decodes `fork`'s envelope. A fork before gloas is an error.
    pub fn from_ssz(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        decode_for_fork!(fork, "ExecutionPayloadEnvelope", |module, variant| Ok(
            variant(module::ExecutionPayloadEnvelope::from_ssz_bytes(bytes)?)
        ))
    }

    pub fn to_ssz(&self) -> Vec<u8> {
        dispatch_unsigned_envelope!(self, |envelope| envelope.to_ssz())
    }

    /// The execution payload, gloas's at both forks.
    pub fn payload(&self) -> &gloas::ExecutionPayload {
        dispatch_unsigned_envelope!(self, |envelope| &envelope.payload)
    }

    pub fn builder_index(&self) -> gloas::BuilderIndex {
        dispatch_unsigned_envelope!(self, |envelope| envelope.builder_index)
    }

    pub fn beacon_block_root(&self) -> Root {
        dispatch_unsigned_envelope!(self, |envelope| envelope.beacon_block_root)
    }

    pub fn parent_beacon_block_root(&self) -> Root {
        dispatch_unsigned_envelope!(self, |envelope| envelope.parent_beacon_block_root)
    }

    /// The envelope's own root, which its builder (or, for a self-build, the
    /// proposer) signs.
    pub fn message_root(&self) -> Root {
        dispatch_unsigned_envelope!(self, |envelope| envelope.hash_tree_root())
    }

    /// The root of the fork's own execution requests, which the bid commits
    /// to.
    pub fn execution_requests_root(&self) -> Root {
        dispatch_unsigned_envelope!(self, |envelope| envelope
            .execution_requests
            .hash_tree_root())
    }

    /// The envelope under `signature`, as the fork-tagged signed envelope.
    pub fn into_signed(self, signature: BlsSignature) -> SignedExecutionPayloadEnvelope {
        match self {
            Self::Gloas(message) => {
                SignedExecutionPayloadEnvelope::Gloas(gloas::SignedExecutionPayloadEnvelope {
                    message,
                    signature,
                })
            }
            Self::Heze(message) => {
                SignedExecutionPayloadEnvelope::Heze(heze::SignedExecutionPayloadEnvelope {
                    message,
                    signature,
                })
            }
        }
    }
}

impl From<gloas::ExecutionPayloadEnvelope> for ExecutionPayloadEnvelope {
    fn from(envelope: gloas::ExecutionPayloadEnvelope) -> Self {
        Self::Gloas(envelope)
    }
}

impl From<heze::ExecutionPayloadEnvelope> for ExecutionPayloadEnvelope {
    fn from(envelope: heze::ExecutionPayloadEnvelope) -> Self {
        Self::Heze(envelope)
    }
}

impl SignedExecutionPayloadEnvelope {
    /// The unsigned envelope and its signature.
    ///
    /// # Panics
    ///
    /// On the feature forks' envelopes, which are never proposed through
    /// these containers (PQ's is signed with leanXMSS): a caller dispatches on
    /// the fork first, as for [`SignedExecutionPayloadEnvelope::signature`].
    pub fn into_parts(self) -> (ExecutionPayloadEnvelope, BlsSignature) {
        match self {
            Self::Gloas(signed) => (
                ExecutionPayloadEnvelope::Gloas(signed.message),
                signed.signature,
            ),
            Self::Heze(signed) => (
                ExecutionPayloadEnvelope::Heze(signed.message),
                signed.signature,
            ),
            Self::Eip8483(_) | Self::Pq(_) => {
                crate::beacon::xmss_fork_has_no_bls("SignedExecutionPayloadEnvelope::into_parts")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_and_an_envelope_round_trip_as_their_own_forks_container() {
        let gloas_block = ProposedBlock::Gloas(gloas::BeaconBlock {
            slot: 5,
            body: gloas::BeaconBlockBody::empty(),
            ..Default::default()
        });
        let heze_block = ProposedBlock::Heze(heze::BeaconBlock {
            slot: 5,
            body: heze::BeaconBlockBody::empty(),
            ..Default::default()
        });
        for block in [&gloas_block, &heze_block] {
            let fork = block.fork();
            assert_eq!(
                &ProposedBlock::from_ssz(fork, &block.to_ssz()).unwrap(),
                block
            );
            let json = serde_json::to_value(block).unwrap();
            assert_eq!(&ProposedBlock::deserialize(fork, json).unwrap(), block);
            let signed = block.clone().into_signed(BlsSignature::default());
            assert_eq!(signed.fork_name(), fork);
            assert_eq!(signed.message_hash_tree_root(), block.block_root());
            assert_eq!(signed.into_proposed().unwrap().0, *block);
        }
        // The two forks' blocks are different containers: same fields set,
        // different roots, and neither decodes as the other.
        assert_ne!(gloas_block.block_root(), heze_block.block_root());
        assert!(ProposedBlock::from_ssz(ForkName::Heze, &gloas_block.to_ssz()).is_err());
        assert!(matches!(
            ProposedBlock::from_ssz(ForkName::Fulu, &gloas_block.to_ssz()),
            Err(Error::UnsupportedForFork {
                fork: ForkName::Fulu,
                ..
            })
        ));
    }
}
