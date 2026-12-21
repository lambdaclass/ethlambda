//! The PQ fork's proofs of many leanXMSS signatures at once (the
//! specification's `stark` module: `ProveAggregates`, `MergeProofs`,
//! `VerifyAggregates`), behind one of two backends, chosen once per process:
//!
//! - **Reference** (the default): the specification's stand-in for a
//!   recursive STARK, which concatenates signatures. A proof is the signatures
//!   of every statement's public keys, in statement order and within a
//!   statement in public-key order, and verification checks each in turn. It
//!   is what the specification's fixtures use.
//! - **leanVM** ([`install_leanvm`]): real leanVM proofs, made and checked
//!   in this process (bindings v0.24.0), as the PQ devnet's other clients make
//!   them. See [`leanvm`].
//!
//! The two encodings are not interchangeable: a node verifies only the proofs
//! its own backend makes, so every node of a network must run the same one.
//! The functions below take the same arguments whichever is installed.
//!
//! Under the reference, the proof is bounded by `MAX_STARK_PROOF_SIZE` (1 MiB),
//! so a block carries at most `MAX_STARK_PROOF_SIZE / SIGNATURE_SIZE` (463)
//! attester signatures. That is a property of the placeholder, not of the fork.

use std::sync::OnceLock;

use rayon::prelude::*;

use ethlambda_types::beacon::constants::{
    XMSS_PUBKEY_SIZE as PUBKEY_SIZE, XMSS_SIGNATURE_SIZE as SIGNATURE_SIZE,
};

use crate::lean_xmss::{self, Message};

pub mod leanvm;

/// The backend every proof of this process goes through.
enum Backend {
    Reference,
    LeanVm(leanvm::LeanVmBackend),
}

static BACKEND: OnceLock<Backend> = OnceLock::new();

fn backend() -> &'static Backend {
    BACKEND.get_or_init(|| Backend::Reference)
}

/// Makes every proof of this process a leanVM proof, made and checked in
/// process, after starting leanVM's prover pool and passing its self-check
/// (about a second). Call once, at startup, before anything proves or
/// verifies: whichever backend is first used stays for the life of the
/// process.
pub fn install_leanvm(config: leanvm::LeanVmConfig) -> Result<(), leanvm::Error> {
    if BACKEND.get().is_some() {
        return Err(leanvm::Error::AlreadyInstalled);
    }
    let backend = leanvm::LeanVmBackend::setup(config)?;
    BACKEND
        .set(Backend::LeanVm(backend))
        .map_err(|_| leanvm::Error::AlreadyInstalled)
}

/// The installed backend's name, for logs: `reference` or `leanvm`.
pub fn backend_name() -> &'static str {
    match backend() {
        Backend::Reference => "reference",
        Backend::LeanVm(_) => "leanvm",
    }
}

/// The specification's `XMSSAggregateStatement`: every public key in `pubkeys`
/// signed `message`, each at whatever leaf its signature carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateStatement {
    pub pubkeys: Vec<[u8; PUBKEY_SIZE]>,
    pub message: Message,
}

/// The signing root a 40-byte message carries in its first 32 bytes (the
/// last 8 are zero), which is what telemetry names a message by.
pub(crate) fn message_root(message: &Message) -> [u8; 32] {
    let mut root = [0u8; 32];
    root.copy_from_slice(&message[..32]);
    root
}

/// Why [`prove_aggregates`] or [`merge_proofs`] refused its input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProveError {
    #[error("{statements} statements but {signature_lists} signature lists")]
    StatementCount {
        statements: usize,
        signature_lists: usize,
    },
    #[error("statement {statement} has {pubkeys} public keys but {signatures} signatures")]
    SignatureCount {
        statement: usize,
        pubkeys: usize,
        signatures: usize,
    },
    #[error("a signature is {0} bytes, not {SIGNATURE_SIZE}")]
    SignatureLength(usize),
    #[error("leanVM could not prove: {0}")]
    LeanVm(String),
}

/// `stark.ProveAggregates(statements, signatures)`: `signatures[i][j]` is the
/// signature of `statements[i].pubkeys[j]`. The reference verifies nothing
/// and only asserts the shapes line up; leanVM refuses a signature that does
/// not verify. Blocks the calling thread for as long as the proof takes,
/// which under leanVM is seconds, and leanVM makes one proof at a time.
pub fn prove_aggregates<S: AsRef<[u8]>>(
    statements: &[AggregateStatement],
    signatures: &[Vec<S>],
) -> Result<Vec<u8>, ProveError> {
    check_shape(statements, signatures)?;
    match backend() {
        Backend::Reference => {
            let raw_sigs: usize = signatures.iter().map(Vec::len).sum();
            let mut call = if raw_sigs > 0 && ethlambda_telemetry::pq_events::is_enabled() {
                let mut msgs: Vec<[u8; 32]> = statements
                    .iter()
                    .filter(|s| !s.pubkeys.is_empty())
                    .map(|s| message_root(&s.message))
                    .collect();
                msgs.sort_unstable();
                msgs.dedup();
                ethlambda_telemetry::pq_events::proof::Call::start(0, raw_sigs, &msgs)
            } else {
                None
            };
            let out: Vec<u8> = signatures
                .iter()
                .flatten()
                .flat_map(|signature| signature.as_ref())
                .copied()
                .collect();
            if let Some(mut call) = call.take() {
                call.backend_finished();
                call.returned(out.len());
            }
            Ok(out)
        }
        Backend::LeanVm(leanvm) => leanvm.prove(statements, signatures),
    }
}

/// `stark.MergeProofs(proofs)`: one proof of the concatenation, in order, of
/// the statement lists the children prove. Each child is its statements and
/// its proof. Children are not verified: verify untrusted ones first.
pub fn merge_proofs<S: AsRef<[AggregateStatement]>, P: AsRef<[u8]>>(
    children: &[(S, P)],
) -> Result<Vec<u8>, ProveError> {
    match backend() {
        Backend::Reference => {
            let mut call = if children.len() > 1 && ethlambda_telemetry::pq_events::is_enabled() {
                let mut msgs: Vec<[u8; 32]> = children
                    .iter()
                    .flat_map(|(stmts, _)| stmts.as_ref().iter())
                    .filter(|s| !s.pubkeys.is_empty())
                    .map(|s| message_root(&s.message))
                    .collect();
                msgs.sort_unstable();
                msgs.dedup();
                ethlambda_telemetry::pq_events::proof::Call::start(children.len(), 0, &msgs)
            } else {
                None
            };
            let out: Vec<u8> = children
                .iter()
                .flat_map(|(_, proof)| proof.as_ref())
                .copied()
                .collect();
            if let Some(mut call) = call.take() {
                call.backend_finished();
                call.returned(out.len());
            }
            Ok(out)
        }
        Backend::LeanVm(leanvm) => leanvm.merge(children),
    }
}

/// `stark.VerifyAggregates(statements, proof)`. Under the reference, `true`
/// only if `proof` holds, for each statement in turn and each of its public
/// keys in order, a signature `xmss.Verify` accepts for the statement's
/// message, and nothing else. Under leanVM, whether the proof proves every
/// `(public key, message)` claim.
pub fn verify_aggregates(statements: &[AggregateStatement], proof: &[u8]) -> bool {
    match backend() {
        Backend::Reference => reference_verify(statements, proof),
        Backend::LeanVm(leanvm) => leanvm.verify(statements, proof),
    }
}

/// Checks `signatures` has one list per statement and one signature of
/// [`SIGNATURE_SIZE`] bytes per public key.
fn check_shape<S: AsRef<[u8]>>(
    statements: &[AggregateStatement],
    signatures: &[Vec<S>],
) -> Result<(), ProveError> {
    if statements.len() != signatures.len() {
        return Err(ProveError::StatementCount {
            statements: statements.len(),
            signature_lists: signatures.len(),
        });
    }
    for (statement, (index, list)) in statements.iter().zip(signatures.iter().enumerate()) {
        if statement.pubkeys.len() != list.len() {
            return Err(ProveError::SignatureCount {
                statement: index,
                pubkeys: statement.pubkeys.len(),
                signatures: list.len(),
            });
        }
    }
    for signature in signatures.iter().flatten() {
        let bytes = signature.as_ref();
        if bytes.len() != SIGNATURE_SIZE {
            return Err(ProveError::SignatureLength(bytes.len()));
        }
    }
    Ok(())
}

/// The reference's `VerifyAggregates`. The signatures are checked in parallel:
/// they are independent, and a block's proof holds hundreds.
fn reference_verify(statements: &[AggregateStatement], proof: &[u8]) -> bool {
    let claims: Vec<(&[u8; PUBKEY_SIZE], &Message)> = statements
        .iter()
        .flat_map(|statement| {
            statement
                .pubkeys
                .iter()
                .map(move |pubkey| (pubkey, &statement.message))
        })
        .collect();
    if proof.len() != claims.len() * SIGNATURE_SIZE {
        return false;
    }
    claims
        .par_iter()
        .zip(proof.par_chunks_exact(SIGNATURE_SIZE))
        .all(|((pubkey, message), signature)| {
            lean_xmss::verify_bytes(&pubkey[..], &message[..], signature)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean_xmss::SecretKey;

    fn signed(seed: u8, leaf: u32, message: &Message) -> ([u8; PUBKEY_SIZE], Vec<u8>) {
        let leaf = u64::from(leaf);
        let key = SecretKey::pruned(&[seed; 32], leaf..=leaf).unwrap();
        let signature = key.sign(message, leaf).unwrap().to_bytes().to_vec();
        (key.public_key().to_bytes(), signature)
    }

    #[test]
    fn a_merged_proof_verifies_against_the_concatenated_statements() {
        let first_message: Message = [1; 40];
        let second_message: Message = [2; 40];
        let (a, sig_a) = signed(10, 40, &first_message);
        let (b, sig_b) = signed(11, 40, &first_message);
        let (c, sig_c) = signed(12, 41, &second_message);
        let first = AggregateStatement {
            pubkeys: vec![a, b],
            message: first_message,
        };
        let second = AggregateStatement {
            pubkeys: vec![c],
            message: second_message,
        };
        let proof_one =
            prove_aggregates(std::slice::from_ref(&first), &[vec![&sig_a, &sig_b]]).unwrap();
        let proof_two = prove_aggregates(std::slice::from_ref(&second), &[vec![&sig_c]]).unwrap();
        assert!(verify_aggregates(std::slice::from_ref(&first), &proof_one));
        let one = [first.clone()];
        let two = [second.clone()];
        let merged =
            merge_proofs(&[(&one[..], &proof_one[..]), (&two[..], &proof_two[..])]).unwrap();
        let both = [first.clone(), second.clone()];
        assert!(verify_aggregates(&both, &merged));
        // Out of order, short, or with a trailing byte, the same signatures fail.
        assert!(!verify_aggregates(&[second, first], &merged));
        assert!(!verify_aggregates(&both, &merged[..merged.len() - 1]));
        let mut long = merged.clone();
        long.push(0);
        assert!(!verify_aggregates(&both, &long));
    }

    #[test]
    fn no_statements_take_the_empty_proof_only() {
        assert!(verify_aggregates(&[], &[]));
        assert!(!verify_aggregates(&[], &[0; SIGNATURE_SIZE]));
        let empty = AggregateStatement {
            pubkeys: vec![],
            message: [0; 40],
        };
        assert!(verify_aggregates(&[empty], &[]));
    }

    #[test]
    fn mismatched_shapes_are_refused() {
        let statement = AggregateStatement {
            pubkeys: vec![[0; PUBKEY_SIZE]],
            message: [0; 40],
        };
        assert_eq!(
            prove_aggregates::<Vec<u8>>(std::slice::from_ref(&statement), &[]),
            Err(ProveError::StatementCount {
                statements: 1,
                signature_lists: 0
            })
        );
        assert_eq!(
            prove_aggregates(std::slice::from_ref(&statement), &[vec![vec![0u8; 3]]]),
            Err(ProveError::SignatureLength(3))
        );
    }
}
