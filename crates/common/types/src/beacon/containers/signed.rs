//! The gloas-family messages that keep their content across PQ but change
//! their signature: a builder's bid, a proposer's preferences and a payload
//! timeliness committee member's vote. Gloas and heze sign them with BLS, PQ
//! with leanXMSS (EIP-8530), and nothing in the bytes says which one they
//! are, so the fork comes from context: the gossip topic's digest, or the
//! Beacon API request's `Eth-Consensus-Version`.
//!
//! Each is one enum, so the rules that read the content (the builder market,
//! the bid and preference rules, fork choice's payload votes) stay one piece
//! of code, and only the signature check and the encoding ask for the fork.

use libssz::{SszDecode as _, SszEncode as _};

use super::{gloas, pq};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::primitives::{HashTreeRoot as _, Root, ValidatorIndex};

macro_rules! signed_message {
    ($(#[$doc:meta])* $name:ident { $content:ident: $content_ty:ty }) => {
        $(#[$doc])*
        // Gloas's stays inline, as it was before PQ, so a gloas message costs
        // no allocation; PQ's leanXMSS signature alone is several times its
        // size, so that one is boxed.
        #[allow(clippy::large_enum_variant)]
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
        #[serde(untagged)]
        pub enum $name {
            /// Gloas's container, which heze keeps.
            Gloas(gloas::$name),
            /// PQ's, signed with leanXMSS. Boxed for its inline signature.
            Pq(Box<pq::$name>),
        }

        impl $name {
            /// Decodes a message of a known fork. A fork without this message
            /// answers with an error rather than a panic, since the fork
            /// comes off the wire.
            pub fn from_ssz(fork: ForkName, bytes: &[u8]) -> Result<Self> {
                match fork {
                    ForkName::Gloas | ForkName::Heze => {
                        Ok(Self::Gloas(gloas::$name::from_ssz_bytes(bytes)?))
                    }
                    ForkName::Pq => Ok(Self::Pq(Box::new(pq::$name::from_ssz_bytes(bytes)?))),
                    ForkName::Phase0
                    | ForkName::Altair
                    | ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb
                    | ForkName::Electra
                    | ForkName::Fulu
                    | ForkName::Lean => Err(Error::UnsupportedForFork {
                        function: stringify!($name),
                        fork,
                    }),
                }
            }

            /// Encodes the message, as its own fork's container.
            pub fn to_ssz(&self) -> Vec<u8> {
                match self {
                    Self::Gloas(inner) => inner.to_ssz(),
                    Self::Pq(inner) => inner.to_ssz(),
                }
            }

            /// Whether this is PQ's container, whose signature is leanXMSS.
            pub fn is_pq(&self) -> bool {
                matches!(self, Self::Pq(_))
            }

            pub fn $content(&self) -> &$content_ty {
                match self {
                    Self::Gloas(inner) => &inner.$content,
                    Self::Pq(inner) => &inner.$content,
                }
            }

            /// The root of the whole signed message, which tells two
            /// signatures over one content apart.
            pub fn signed_root(&self) -> Root {
                match self {
                    Self::Gloas(inner) => inner.hash_tree_root(),
                    Self::Pq(inner) => inner.hash_tree_root(),
                }
            }
        }

        impl From<gloas::$name> for $name {
            fn from(message: gloas::$name) -> Self {
                Self::Gloas(message)
            }
        }

        /// Equal to a gloas-family message when it is that message.
        impl PartialEq<gloas::$name> for $name {
            fn eq(&self, other: &gloas::$name) -> bool {
                matches!(self, Self::Gloas(message) if message == other)
            }
        }

        impl From<pq::$name> for $name {
            fn from(message: pq::$name) -> Self {
                Self::Pq(Box::new(message))
            }
        }
    };
}

signed_message! {
    /// A builder's signed bid.
    SignedExecutionPayloadBid { message: gloas::ExecutionPayloadBid }
}

signed_message! {
    /// A proposer's signed preferences.
    SignedProposerPreferences { message: gloas::ProposerPreferences }
}

signed_message! {
    /// A payload timeliness committee member's vote.
    PayloadAttestationMessage { data: gloas::PayloadAttestationData }
}

impl PayloadAttestationMessage {
    pub fn validator_index(&self) -> ValidatorIndex {
        match self {
            Self::Gloas(inner) => inner.validator_index,
            Self::Pq(inner) => inner.validator_index,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::primitives::XmssSignature;

    fn bid() -> gloas::ExecutionPayloadBid {
        gloas::ExecutionPayloadBid {
            slot: 7,
            value: 3,
            ..Default::default()
        }
    }

    #[test]
    fn each_fork_decodes_its_own_container() {
        let gloas_bid = SignedExecutionPayloadBid::from(gloas::SignedExecutionPayloadBid {
            message: bid(),
            signature: Default::default(),
        });
        let pq_bid = SignedExecutionPayloadBid::from(pq::SignedExecutionPayloadBid {
            message: bid(),
            signature: XmssSignature::default(),
        });
        assert_eq!(gloas_bid.message(), pq_bid.message());
        assert_ne!(gloas_bid.to_ssz(), pq_bid.to_ssz());
        for fork in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                SignedExecutionPayloadBid::from_ssz(fork, &gloas_bid.to_ssz()).unwrap(),
                gloas_bid
            );
        }
        assert_eq!(
            SignedExecutionPayloadBid::from_ssz(ForkName::Pq, &pq_bid.to_ssz()).unwrap(),
            pq_bid
        );
        // A signature of the other length is not a message of the fork.
        assert!(SignedExecutionPayloadBid::from_ssz(ForkName::Pq, &gloas_bid.to_ssz()).is_err());
        assert!(SignedExecutionPayloadBid::from_ssz(ForkName::Gloas, &pq_bid.to_ssz()).is_err());
        assert!(SignedExecutionPayloadBid::from_ssz(ForkName::Fulu, &gloas_bid.to_ssz()).is_err());
    }

    #[test]
    fn json_is_the_fork_container_untagged() {
        let message = PayloadAttestationMessage::from(pq::PayloadAttestationMessage {
            validator_index: 4,
            data: Default::default(),
            signature: XmssSignature::default(),
        });
        let json = serde_json::to_value(&message).unwrap();
        assert_eq!(json["validator_index"], "4");
        let back: pq::PayloadAttestationMessage = serde_json::from_value(json).unwrap();
        assert_eq!(PayloadAttestationMessage::from(back), message);
    }
}
