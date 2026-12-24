//! A gloas execution payload envelope stored without the parts of its payload
//! the execution client keeps: the transactions and the withdrawals.
//!
//! A storage format of this node's own, not a consensus container. The block
//! access list stays in it, because an execution client may prune its copy
//! (`engine_getPayloadBodiesByHashV2` then answers `null` for it), and so do
//! the execution requests, which that method does not return at all.

use libssz::SszEncode as _;
use libssz_derive::{SszDecode, SszEncode};

use crate::beacon::containers::gloas::{
    ExecutionPayloadEnvelope, SignedExecutionPayloadEnvelope, Transactions, Withdrawals,
};
use crate::beacon::primitives::{HashTreeRoot as _, Root};

/// What an execution client returns of a payload, and what a
/// [`BlindedEnvelope`] is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadBody {
    pub transactions: Transactions,
    pub withdrawals: Withdrawals,
}

/// A [`SignedExecutionPayloadEnvelope`] whose payload lost its transactions
/// and withdrawals, with what it takes to put them back and know they are the
/// right ones.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct BlindedEnvelope {
    /// The envelope, its two body lists empty.
    envelope: SignedExecutionPayloadEnvelope,
    /// The hash tree root of the whole envelope, signature included. A rebuilt
    /// envelope with this root is the original one, so the signature checked
    /// when it was imported still stands.
    full_root: Root,
    /// The SSZ length of the whole envelope, so a byte budget can be applied
    /// before the body is asked for.
    full_ssz_len: u64,
}

impl From<SignedExecutionPayloadEnvelope> for BlindedEnvelope {
    fn from(mut envelope: SignedExecutionPayloadEnvelope) -> Self {
        let full_root = envelope.hash_tree_root();
        let full_ssz_len = envelope.encoded_len() as u64;
        envelope.message.payload.transactions = Default::default();
        envelope.message.payload.withdrawals = Default::default();
        Self {
            envelope,
            full_root,
            full_ssz_len,
        }
    }
}

impl BlindedEnvelope {
    /// The envelope's message, its payload's transactions and withdrawals
    /// empty. Every other field is the original's.
    pub fn message_without_body(&self) -> &ExecutionPayloadEnvelope {
        &self.envelope.message
    }

    /// The SSZ length of the envelope this rebuilds to.
    pub fn full_ssz_len(&self) -> usize {
        usize::try_from(self.full_ssz_len).unwrap_or(usize::MAX)
    }

    /// The original envelope, or `None` when `body` is not its payload's.
    pub fn rebuild(self, body: PayloadBody) -> Option<SignedExecutionPayloadEnvelope> {
        let mut envelope = self.envelope;
        envelope.message.payload.transactions = body.transactions;
        envelope.message.payload.withdrawals = body.withdrawals;
        (envelope.hash_tree_root() == self.full_root).then_some(envelope)
    }
}
