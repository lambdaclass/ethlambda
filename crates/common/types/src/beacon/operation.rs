//! The four operations a block carries besides attestations, as one value for
//! the code that moves them between gossip, the Beacon API and the pool.

use libssz::SszEncode as _;

use super::containers::{capella, electra, pq, shared};

/// One proposer slashing, attester slashing, voluntary exit or BLS change.
///
/// An attester slashing is held in electra's shape at every fork from electra
/// on. Gloas's container (EIP-7688 makes `IndexedAttestation` progressive)
/// has the same fields and the same SSZ bytes; only its merkle root and the
/// list's bound differ, and every valid gloas slashing fits electra's bound.
/// So one shape serves the pool, the gossip rules and block production, and
/// its encoding is also what a gloas topic carries.
///
/// PQ's two slashings are their own variants: their signatures are leanXMSS,
/// one per attester in an attester slashing (EIP-8530, EIP-8558), which no
/// earlier container holds. PQ has no voluntary exits
/// (a validator exits with a withdrawal request) and BLS changes do not exist, so neither has a PQ variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeaconOperation {
    ProposerSlashing(shared::ProposerSlashing),
    AttesterSlashing(electra::AttesterSlashing),
    VoluntaryExit(shared::SignedVoluntaryExit),
    BlsToExecutionChange(capella::SignedBLSToExecutionChange),
    /// Boxed for its two inline leanXMSS signatures.
    PqProposerSlashing(Box<pq::ProposerSlashing>),
    PqAttesterSlashing(Box<pq::AttesterSlashing>),
}

impl BeaconOperation {
    /// The SSZ encoding gossip publishes: from electra to heze the same under
    /// every fork's digest, at PQ PQ's own container.
    pub fn to_ssz(&self) -> Vec<u8> {
        match self {
            Self::ProposerSlashing(op) => op.to_ssz(),
            Self::AttesterSlashing(op) => op.to_ssz(),
            Self::VoluntaryExit(op) => op.to_ssz(),
            Self::BlsToExecutionChange(op) => op.to_ssz(),
            Self::PqProposerSlashing(op) => op.to_ssz(),
            Self::PqAttesterSlashing(op) => op.to_ssz(),
        }
    }

    /// The attester slashing this is, if it is one, in the shape fork choice
    /// takes it.
    pub fn attester_slashing(&self) -> Option<WireAttesterSlashing> {
        match self {
            Self::AttesterSlashing(op) => Some(WireAttesterSlashing::Electra(Box::new(op.clone()))),
            Self::PqAttesterSlashing(op) => Some(WireAttesterSlashing::Pq(op.clone())),
            Self::ProposerSlashing(_)
            | Self::VoluntaryExit(_)
            | Self::BlsToExecutionChange(_)
            | Self::PqProposerSlashing(_) => None,
        }
    }

    /// Whether this is an operation of PQ, whose signatures are leanXMSS.
    pub fn is_pq(&self) -> bool {
        matches!(
            self,
            Self::PqProposerSlashing(_) | Self::PqAttesterSlashing(_)
        )
    }
}

/// An attester slashing that arrived on its own, from gossip or the Beacon
/// API, rather than in a block: what the network side hands the chain actor
/// for fork choice's `on_attester_slashing`. The two shapes [`BeaconOperation`]
/// holds one in, boxed since the message carrying it is as large as its
/// largest variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireAttesterSlashing {
    /// Electra through heze, signed with BLS.
    Electra(Box<electra::AttesterSlashing>),
    /// PQ, one leanXMSS signature per attester.
    Pq(Box<pq::AttesterSlashing>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::primitives::{BlsPubkey, BlsSignature, H160};

    fn round_trip<T>(op: &T)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_value(op).unwrap();
        assert_eq!(&serde_json::from_value::<T>(json).unwrap(), op);
    }

    #[test]
    fn serde_the_four_signed_operations_round_trip() {
        let header = shared::SignedBeaconBlockHeader {
            message: shared::BeaconBlockHeader {
                slot: 9,
                proposer_index: 4,
                ..Default::default()
            },
            signature: BlsSignature([1; 96]),
        };
        round_trip(&shared::ProposerSlashing {
            signed_header_1: header.clone(),
            signed_header_2: header,
        });
        round_trip(&shared::SignedVoluntaryExit {
            message: shared::VoluntaryExit {
                epoch: 3,
                validator_index: 8,
            },
            signature: BlsSignature([2; 96]),
        });
        round_trip(&capella::SignedBLSToExecutionChange {
            message: capella::BLSToExecutionChange {
                validator_index: 5,
                from_bls_pubkey: BlsPubkey([3; 48]),
                to_execution_address: H160([4; 20]),
            },
            signature: BlsSignature([5; 96]),
        });
        let indexed = |indices: Vec<u64>| electra::IndexedAttestation {
            attesting_indices: indices.try_into().unwrap(),
            data: Default::default(),
            signature: BlsSignature([6; 96]),
        };
        round_trip(&electra::AttesterSlashing {
            attestation_1: indexed(vec![1, 5, 9]),
            attestation_2: indexed(vec![5, 9, 12]),
        });
    }

    #[test]
    fn serde_a_beacon_api_voluntary_exit_decodes() {
        let json = serde_json::json!({
            "message": { "epoch": "1", "validator_index": "2" },
            "signature": format!("0x{}", "ab".repeat(96)),
        });
        let exit: shared::SignedVoluntaryExit = serde_json::from_value(json).unwrap();
        assert_eq!(exit.message.epoch, 1);
        assert_eq!(exit.message.validator_index, 2);
        assert_eq!(exit.signature, BlsSignature([0xab; 96]));
    }

    /// Either fork's attester slashing is one fork choice takes, and no other
    /// operation is.
    #[test]
    fn only_the_attester_slashings_are_ones() {
        let electra_half = || electra::IndexedAttestation {
            attesting_indices: vec![1u64, 5].try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        let electra = electra::AttesterSlashing {
            attestation_1: electra_half(),
            attestation_2: electra_half(),
        };
        assert_eq!(
            BeaconOperation::AttesterSlashing(electra.clone()).attester_slashing(),
            Some(WireAttesterSlashing::Electra(Box::new(electra)))
        );
        let pq_half = || pq::IndexedAttestation {
            attesting_indices: vec![1u64, 5].try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        let pq = Box::new(pq::AttesterSlashing {
            attestation_1: pq_half(),
            attestation_2: pq_half(),
        });
        assert_eq!(
            BeaconOperation::PqAttesterSlashing(pq.clone()).attester_slashing(),
            Some(WireAttesterSlashing::Pq(pq))
        );
        for other in [
            BeaconOperation::ProposerSlashing(Default::default()),
            BeaconOperation::VoluntaryExit(Default::default()),
            BeaconOperation::BlsToExecutionChange(capella::SignedBLSToExecutionChange {
                message: capella::BLSToExecutionChange {
                    validator_index: 5,
                    from_bls_pubkey: BlsPubkey([3; 48]),
                    to_execution_address: H160([4; 20]),
                },
                signature: Default::default(),
            }),
            BeaconOperation::PqProposerSlashing(Default::default()),
        ] {
            assert_eq!(other.attester_slashing(), None);
        }
    }

    #[test]
    fn to_ssz_matches_the_wrapped_container() {
        let exit = shared::SignedVoluntaryExit::default();
        let expected = exit.to_ssz();
        assert_eq!(BeaconOperation::VoluntaryExit(exit).to_ssz(), expected);
    }
}
