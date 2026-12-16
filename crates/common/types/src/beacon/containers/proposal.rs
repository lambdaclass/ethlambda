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
//!
//! PQ's block and envelope are here too, signed with leanXMSS: its RANDAO
//! reveal is a VRF proof and its bid an XMSS-signed one, so the accessors that
//! hand out a BLS value (`randao_reveal`, `signed_bid`, `into_signed`) are a
//! BLS-signed fork's alone, and PQ's are their `_pq` counterparts.

use libssz::{SszDecode as _, SszEncode as _};

use super::{SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas, heze, pq};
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
            fork @ (ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            // A PQ proposal is only ever built here (`From`), not read from
            // bytes: what reads one goes on to its BLS reveal, bid or
            // signature, which a PQ value has none of.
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
    /// Boxed: a PQ body inlines its 1,320-byte VRF proof.
    Pq(Box<pq::BeaconBlock>),
}

macro_rules! dispatch_block {
    ($block:expr, |$inner:ident| $body:expr) => {
        match $block {
            ProposedBlock::Gloas($inner) => $body,
            ProposedBlock::Heze($inner) => $body,
            ProposedBlock::Pq($inner) => $body,
        }
    };
}

/// [`dispatch_block`] over the two BLS-signed forks, a PQ block reaching
/// `pq_has_no_bls_form`: for an accessor whose value is a BLS one.
macro_rules! dispatch_bls_block {
    ($block:expr, $function:literal, |$inner:ident| $body:expr) => {
        match $block {
            ProposedBlock::Gloas($inner) => $body,
            ProposedBlock::Heze($inner) => $body,
            ProposedBlock::Pq(_) => crate::beacon::pq_has_no_bls_form($function),
        }
    };
}

impl ProposedBlock {
    /// The fork whose container this is.
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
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
            | ForkName::Pq
            | ForkName::Lean => Err(serde::de::Error::custom(format_args!(
                "fork {} has no BLS-signed bid-carrying block",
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

    /// The BLS RANDAO reveal of a gloas or heze block. A PQ block's is a VRF
    /// proof, [`pq::BeaconBlockBody::randao_reveal`].
    pub fn randao_reveal(&self) -> BlsSignature {
        dispatch_bls_block!(self, "ProposedBlock::randao_reveal", |block| block
            .body
            .randao_reveal)
    }

    /// The BLS-signed bid a gloas or heze body commits to. A PQ body's bid is
    /// XMSS-signed; [`Self::bid`] is the message every fork carries.
    pub fn signed_bid(&self) -> &gloas::SignedExecutionPayloadBid {
        dispatch_bls_block!(self, "ProposedBlock::signed_bid", |block| &block
            .body
            .signed_execution_payload_bid)
    }

    /// The bid the body commits to, which every one of these forks carries.
    pub fn bid(&self) -> &gloas::ExecutionPayloadBid {
        dispatch_block!(self, |block| &block
            .body
            .signed_execution_payload_bid
            .message)
    }

    pub fn attestation_count(&self) -> usize {
        dispatch_block!(self, |block| block.body.attestations.len())
    }

    /// The payload attestations the body carries: none at PQ, whose blocks
    /// no longer carry them (EIP-8530).
    pub fn payload_attestation_count(&self) -> usize {
        match self {
            Self::Gloas(block) => block.body.payload_attestations.len(),
            Self::Heze(block) => block.body.payload_attestations.len(),
            Self::Pq(_) => 0,
        }
    }

    /// The block under a BLS `signature`, as the fork-tagged signed block. A
    /// PQ block is signed with leanXMSS, [`Self::into_signed_pq`].
    pub fn into_signed(self, signature: BlsSignature) -> SignedBeaconBlock {
        match self {
            Self::Gloas(message) => {
                SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock { message, signature })
            }
            Self::Heze(message) => {
                SignedBeaconBlock::Heze(heze::SignedBeaconBlock { message, signature })
            }
            Self::Pq(_) => crate::beacon::pq_has_no_bls_form("ProposedBlock::into_signed"),
        }
    }

    /// A PQ block under its proposer's leanXMSS `signature`. Refused for a
    /// BLS-signed fork's block.
    pub fn into_signed_pq(
        self,
        signature: crate::beacon::primitives::XmssSignature,
    ) -> Result<SignedBeaconBlock> {
        match self {
            Self::Pq(message) => Ok(SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
                message: *message,
                signature,
            }))),
            other => Err(Error::UnsupportedForFork {
                function: "ProposedBlock::into_signed_pq",
                fork: other.fork(),
            }),
        }
    }

    /// The PQ block this is, if it is one.
    pub fn as_pq(&self) -> Option<&pq::BeaconBlock> {
        match self {
            Self::Pq(block) => Some(block),
            Self::Gloas(_) | Self::Heze(_) => None,
        }
    }

    /// The gloas block this is, if it is one.
    pub fn as_gloas(&self) -> Option<&gloas::BeaconBlock> {
        match self {
            Self::Gloas(block) => Some(block),
            Self::Heze(_) | Self::Pq(_) => None,
        }
    }

    /// The heze block this is, if it is one.
    pub fn as_heze(&self) -> Option<&heze::BeaconBlock> {
        match self {
            Self::Heze(block) => Some(block),
            Self::Gloas(_) | Self::Pq(_) => None,
        }
    }
}

impl From<pq::BeaconBlock> for ProposedBlock {
    fn from(block: pq::BeaconBlock) -> Self {
        Self::Pq(Box::new(block))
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
    /// `None` for a fork whose blocks carry their payload.
    pub fn into_proposed(self) -> Option<(ProposedBlock, BlsSignature)> {
        match self {
            Self::Gloas(block) => Some((ProposedBlock::Gloas(block.message), block.signature)),
            Self::Heze(block) => Some((ProposedBlock::Heze(block.message), block.signature)),
            // A PQ block is signed with leanXMSS: not a BLS-signed proposal.
            Self::Phase0(_)
            | Self::Altair(_)
            | Self::Bellatrix(_)
            | Self::Capella(_)
            | Self::Deneb(_)
            | Self::Electra(_)
            | Self::Fulu(_)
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
    Pq(pq::ExecutionPayloadEnvelope),
}

macro_rules! dispatch_unsigned_envelope {
    ($envelope:expr, |$inner:ident| $body:expr) => {
        match $envelope {
            ExecutionPayloadEnvelope::Gloas($inner) => $body,
            ExecutionPayloadEnvelope::Heze($inner) => $body,
            ExecutionPayloadEnvelope::Pq($inner) => $body,
        }
    };
}

impl ExecutionPayloadEnvelope {
    /// The fork whose container this is.
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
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

    /// The length of [`Self::to_ssz`]'s bytes, without encoding them.
    pub fn encoded_len(&self) -> usize {
        dispatch_unsigned_envelope!(self, |envelope| envelope.encoded_len())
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

    /// The envelope under a BLS `signature`, as the fork-tagged signed
    /// envelope. A PQ envelope is signed with leanXMSS,
    /// [`Self::into_signed_pq`].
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
            Self::Pq(_) => {
                crate::beacon::pq_has_no_bls_form("ExecutionPayloadEnvelope::into_signed")
            }
        }
    }

    /// A PQ envelope under its builder's (or, self-built, its proposer's)
    /// leanXMSS `signature`. Refused for a BLS-signed fork's envelope.
    pub fn into_signed_pq(
        self,
        signature: crate::beacon::primitives::XmssSignature,
    ) -> Result<SignedExecutionPayloadEnvelope> {
        match self {
            Self::Pq(message) => Ok(SignedExecutionPayloadEnvelope::Pq(Box::new(
                pq::SignedExecutionPayloadEnvelope { message, signature },
            ))),
            other => Err(Error::UnsupportedForFork {
                function: "ExecutionPayloadEnvelope::into_signed_pq",
                fork: other.fork(),
            }),
        }
    }
}

impl From<pq::ExecutionPayloadEnvelope> for ExecutionPayloadEnvelope {
    fn from(envelope: pq::ExecutionPayloadEnvelope) -> Self {
        Self::Pq(envelope)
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
    /// The unsigned envelope and its BLS signature. Panics on a PQ envelope,
    /// which is signed with leanXMSS and is not a BLS-signed proposal.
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
            Self::Pq(_) => {
                crate::beacon::pq_has_no_bls_form("SignedExecutionPayloadEnvelope::into_parts")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PQ proposal is tagged, read and signed as one, but not decoded: the
    /// callers of the decoders go on to BLS values it does not have.
    #[test]
    fn a_pq_proposal_is_built_and_signed_but_not_decoded() {
        let signature = crate::beacon::primitives::XmssSignature::default();
        let block = ProposedBlock::from(pq::BeaconBlock {
            slot: 9,
            ..Default::default()
        });
        assert_eq!((block.fork(), block.slot()), (ForkName::Pq, 9));
        assert!(ProposedBlock::from_ssz(ForkName::Pq, &block.to_ssz()).is_err());
        let json = serde_json::to_value(&block).unwrap();
        assert!(ProposedBlock::deserialize(ForkName::Pq, json).is_err());
        assert!(ExecutionPayloadEnvelope::from_ssz(ForkName::Pq, &[]).is_err());
        let root = block.block_root();
        let signed = block.into_signed_pq(signature.clone()).unwrap();
        assert_eq!(signed.message_hash_tree_root(), root);
        let gloas = ProposedBlock::Gloas(gloas::BeaconBlock::default());
        assert!(gloas.into_signed_pq(signature).is_err());
    }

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
