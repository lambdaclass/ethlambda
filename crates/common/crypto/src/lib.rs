//! XMSS signature aggregation and verification, wrapping leanVM.
//!
//! [`init_leanvm`] must be called once at startup, before anything else here: it compiles
//! the aggregation bytecode and fixes the prover's allocator. Proving panics without it,
//! and decoding a stored proof misreports as a corrupt proof. Binaries call it straight
//! after argument parsing; tests that touch a proof call it themselves.
//!
//! Everything else assumes it has run. Aggregation produces Type-1 proofs (one message,
//! one slot) and Type-2 proofs (several messages merged); both travel without their
//! participant pubkeys, which a receiver rebuilds from its own validator registry.
//!
//! # One aggregate type, grouped by `(epoch, message)`
//!
//! leanVM has a single `AggregateSignature`, whose XMSS claims are grouped by
//! `(epoch, message)`. This crate builds the same grouping: one [`XmssGroup`]
//! per distinct pair, carrying that pair's strictly sorted, deduplicated keys.
//! Type-1 and Type-2 are the same object here, one group versus several, and
//! the wrappers below only differ in how many groups they build.
//!
//! Two consequences run through everything in this module:
//!
//! - **A slot can carry several messages.** Validators attest moments apart and
//!   can see justification advance in between, so two distinct `AttestationData`
//!   at one slot is ordinary rather than equivocation, and a proposer packs
//!   both. Each pair is its own group, and the groups are ordered on the whole
//!   pair: with two of them at one slot, ordering on the epoch alone would
//!   rebuild a different signer set and fail a valid proof.
//! - **The binding travels out of band.** The without-pubkeys wire form carries
//!   neither the keys nor the `(slot, message)` pairs, so a decode has to
//!   rebuild the whole signer set from the caller's own view of it (a
//!   [`SignerSet`] per claim). A set or binding other than the one aggregated
//!   decodes fine and fails verification, since the proof binds a hash of the
//!   structure: the `(message, slot)` check is inside the SNARK now, not a
//!   cheap field compare ahead of it.

use ethlambda_types::{block::ByteList512KiB, primitives::H256};

use crate::signature::{ValidatorPublicKey, ValidatorSignature};
use leanvm::{ClaimSelection, EthereumProof, SignatureClaims, XmssClaimGroup, aggregate, xmss};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{OnceLock, mpsc};
use std::thread;
use thiserror::Error;
use tracing::error;

/// Beacon Chain BLS12-381 signatures (the specification's `bls` module).
pub mod bls;
mod metrics;
pub mod signature;

#[cfg(feature = "shadow-integration")]
pub mod shadow_cost;

/// log(1/rate) for the WHIR commitment scheme used inside the aggregation prover.
const LOG_INV_RATE: usize = 2;

/// Raw XMSS input as [`aggregate`] takes it: the key, the epoch it signed at,
/// the message, and the signature.
type RawXmss = Vec<(
    xmss::XmssPublicKey,
    xmss::Epoch,
    xmss::Message,
    xmss::XmssSignature,
)>;

/// Initializes the leanVM backend. Call once at startup, before any other function here.
///
/// Everything downstream assumes this has run: proving panics without the aggregation
/// bytecode, and decoding a stored proof needs it too, since a decode rebuilds the
/// bytecode claim and fails without it, which surfaces as a bogus
/// `DeserializationFailed`. Doing it up front keeps the cost off the first duty.
///
/// `use_arena` picks the prover's allocator. leanVM's arena recycles the prover's large
/// transient buffers across proofs instead of re-faulting them, so its pages stay
/// resident for the lifetime of the node; the system allocator trades throughput for
/// memory that comes back.
///
/// Idempotent: every step is `Once`/`OnceLock` guarded.
pub fn init_leanvm(use_arena: bool) {
    if use_arena {
        leanvm::setup_prover();
    } else {
        leanvm::setup_prover_without_arena();
    }
}

/// A proving job queued for the prover thread.
type ProverJob = Box<dyn FnOnce() + Send>;

/// Runs `job` on the process's one prover thread and blocks until it returns.
///
/// leanVM allows one proof at a time per process; a second concurrent one panics.
/// The single thread serializes them, and it is also what bounds the arena:
/// leanVM's arena hands each thread that proves its own slab and never takes it
/// back, and the thread driving a proof is the one whose slab fills. Proving from
/// whichever thread asked would pin one proof's peak per thread ever used, which
/// is how aggregators running `--prover-arena` grew until they were OOM-killed.
///
/// Wrap only the prove call: decoding and argument conversion run fine on the
/// caller. A job must not call back into this function, since the prover thread
/// would then wait on itself.
///
/// A panicking job is caught on the prover thread, so one bad proof cannot take
/// down every later one, and is re-raised on the caller.
fn prove<T, F>(job: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let task: ProverJob = Box::new(move || {
        let outcome = panic::catch_unwind(AssertUnwindSafe(job));
        if outcome.is_err() {
            error!("a proving job panicked; the prover thread carries on");
        }
        // The caller waits on the reply until it arrives, so the send cannot fail.
        let _ = reply_tx.send(outcome);
    });
    prover_queue()
        .send(task)
        .expect("the prover thread never exits");
    reply_rx
        .recv()
        .expect("the prover thread replies to every job")
        .unwrap_or_else(|payload| panic::resume_unwind(payload))
}

/// The prover thread's job queue, spawning the thread on first use.
///
/// The thread lives for the rest of the process.
fn prover_queue() -> &'static mpsc::Sender<ProverJob> {
    static QUEUE: OnceLock<mpsc::Sender<ProverJob>> = OnceLock::new();
    QUEUE.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<ProverJob>();
        thread::Builder::new()
            .name("leanvm-prover".to_string())
            .spawn(move || rx.into_iter().for_each(|job| job()))
            .expect("failed to spawn the leanVM prover thread");
        tx
    })
}

/// One claim inside an aggregate: the `(message, slot)` a set of validators
/// signed, and the keys of those validators.
///
/// Both halves are needed to decode a stored proof, and neither is on the wire:
/// see the module docs.
#[derive(Clone, Debug)]
pub struct SignerSet {
    /// The signed message: an `AttestationData` root, or a block root.
    pub message: H256,
    /// The slot the signature was made at, which is the XMSS epoch.
    pub slot: u32,
    /// The validators the claim binds, in any order and with duplicates allowed;
    /// [`wire_keys`] sorts and deduplicates as leanVM's signer set requires.
    pub public_keys: Vec<ValidatorPublicKey>,
}

impl SignerSet {
    pub fn new(message: H256, slot: u32, public_keys: Vec<ValidatorPublicKey>) -> Self {
        Self {
            message,
            slot,
            public_keys,
        }
    }
}

/// A raw XMSS signature paired with the `(message, slot, public_key)` claim
/// it signed, for direct inclusion in a Type-2 merge without first wrapping
/// it in a singleton Type-1 SNARK.
#[derive(Clone)]
pub struct RawXmssClaim {
    pub message: H256,
    pub slot: u32,
    pub public_key: ValidatorPublicKey,
    pub signature: ValidatorSignature,
}

impl RawXmssClaim {
    pub fn new(
        message: H256,
        slot: u32,
        public_key: ValidatorPublicKey,
        signature: ValidatorSignature,
    ) -> Self {
        Self {
            message,
            slot,
            public_key,
            signature,
        }
    }
}

/// Error type for signature aggregation operations.
#[derive(Debug, Error)]
pub enum AggregationError {
    #[error("empty input")]
    EmptyInput,

    #[error("public key count ({0}) does not match signature count ({1})")]
    CountMismatch(usize, usize),

    #[error("proof size too big: {0} bytes")]
    ProofTooBig(usize),

    #[error("child proof deserialization failed at index {0}")]
    ChildDeserializationFailed(usize),

    #[error("outer proof deserialization failed")]
    DeserializationFailed,

    #[error("need at least 2 children for recursive aggregation, got {0}")]
    InsufficientChildren(usize),

    #[error("split-by-message target not found in the aggregate's signer set")]
    UnknownMessage,

    #[error("split-by-message target matched several slots")]
    MultipleMessages,

    #[error("prover failure: {0}")]
    ProverFailure(String),
}

/// Error type for signature verification operations.
#[derive(Debug, Error)]
pub enum VerificationError {
    #[error("proof deserialization failed")]
    DeserializationFailed,

    #[error("verification failed: {0}")]
    VerificationFailed(String),
}

// =====================================================================
// Helpers
// =====================================================================

/// The signer set leanVM binds, built from the caller's view of the claims.
///
/// One group per `(slot, message)` pair, holding that pair's keys strictly
/// sorted and deduplicated, with the groups themselves sorted on the pair.
/// Claims sharing a pair merge into one group, so their keys are unioned; two
/// messages at one slot are two groups, which is what a block carries whenever
/// validators disagree inside a slot.
///
/// Getting the membership wrong is not caught at decode: it changes the digest
/// the proof is checked against, so it surfaces as a verification failure.
/// Getting the order wrong is caught, as a decode failure on a valid proof.
fn wire_keys(components: &[SignerSet]) -> SignatureClaims {
    let mut groups: Vec<XmssClaimGroup> = Vec::with_capacity(components.len());
    for component in components {
        let keys = component.public_keys.iter().map(|pk| pk.as_inner().clone());
        match groups
            .iter_mut()
            .find(|group| group.epoch == component.slot && group.message == component.message.0)
        {
            Some(group) => group.keys.extend(keys),
            None => groups.push(XmssClaimGroup {
                epoch: component.slot,
                message: component.message.0,
                keys: keys.collect(),
            }),
        }
    }
    for group in &mut groups {
        sort_dedup(&mut group.keys);
    }
    // leanVM wants the groups strictly increasing on `(epoch, message)`, and a
    // slot can hold two of them, so the message is load-bearing in the order:
    // ordering on the epoch alone leaves such a pair in the caller's order, and
    // leanVM turns that away at decode as a malformed signer set, on a proof
    // that is perfectly valid.
    groups.sort_unstable_by_key(|group| (group.epoch, group.message));
    SignatureClaims {
        xmss: groups,
        sphincs: Vec::new(),
    }
}

/// [`wire_keys`] for a single claim, which cannot conflict with itself.
fn one_group(message: &H256, slot: u32, public_keys: &[ValidatorPublicKey]) -> SignatureClaims {
    let mut keys: Vec<_> = public_keys.iter().map(|pk| pk.as_inner().clone()).collect();
    sort_dedup(&mut keys);
    SignatureClaims {
        xmss: vec![XmssClaimGroup {
            epoch: slot,
            message: message.0,
            keys,
        }],
        sphincs: Vec::new(),
    }
}

/// A group's keys as leanVM's signer set requires them: strictly sorted, so the
/// list's length is a count of distinct claims and no key is covered twice.
///
/// The aggregator does the same to its raw inputs, so a verifier that skips this
/// hands over a different digest and fails a proof that is in fact valid.
fn sort_dedup(keys: &mut Vec<xmss::XmssPublicKey>) {
    keys.sort_unstable();
    keys.dedup();
}

/// Pair raw XMSS keys with their signatures for [`aggregate`], all at one
/// `(message, slot)`.
fn raw_xmss_inputs(
    public_keys: Vec<ValidatorPublicKey>,
    signatures: Vec<ValidatorSignature>,
    message: &H256,
    slot: u32,
) -> RawXmss {
    public_keys
        .into_iter()
        .zip(signatures)
        .map(|(pk, sig)| (pk.into_inner(), slot, message.0, sig.into_inner()))
        .collect()
}

/// Decompress the stored Type-1 children of a recursive aggregation, all of
/// which share one `(message, slot)`.
fn decompress_children(
    children: Vec<(Vec<ValidatorPublicKey>, ByteList512KiB)>,
    message: &H256,
    slot: u32,
) -> Result<Vec<EthereumProof>, AggregationError> {
    children
        .into_iter()
        .enumerate()
        .map(|(index, (pubkeys, proof_bytes))| {
            let keys = one_group(message, slot, &pubkeys);
            EthereumProof::from_bytes_without_pubkeys(proof_bytes.iter().as_slice(), keys)
                .map_err(|_| AggregationError::ChildDeserializationFailed(index))
        })
        .collect()
}

fn compress_to_byte_list(sig: &EthereumProof) -> Result<ByteList512KiB, AggregationError> {
    let serialized = sig.to_bytes_without_pubkeys();
    let len = serialized.len();
    ByteList512KiB::try_from(serialized).map_err(|_| AggregationError::ProofTooBig(len))
}

/// leanVM's aggregation errors, kept as their own text.
///
/// They cover both proving failures and malformed requests (a child that does
/// not verify, too many children); the message says which, and no caller here
/// branches on the distinction.
fn aggregation_failed(err: leanvm::AggregationError) -> AggregationError {
    AggregationError::ProverFailure(err.to_string())
}

// =====================================================================
// Type-1 aggregation (single message, single slot)
// =====================================================================

/// Aggregate multiple XMSS signatures into a single Type-1 proof.
///
/// All signatures must bind to the same `(message, slot)` pair, which becomes
/// the aggregate's one [`XmssGroup`].
///
/// Returns the leanVM `AggregateSignature::to_bytes_without_pubkeys()` bytes,
/// packed as `ByteList512KiB` for the on-wire SSZ proof field. The participant
/// pubkeys stay off the wire: a receiver rebuilds the set from the aggregation
/// bits and its own validator registry.
pub fn aggregate_signatures(
    public_keys: Vec<ValidatorPublicKey>,
    signatures: Vec<ValidatorSignature>,
    message: &H256,
    slot: u32,
) -> Result<ByteList512KiB, AggregationError> {
    if public_keys.len() != signatures.len() {
        return Err(AggregationError::CountMismatch(
            public_keys.len(),
            signatures.len(),
        ));
    }
    if public_keys.is_empty() {
        return Err(AggregationError::EmptyInput);
    }

    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        let agg_n = public_keys.len();
        let count_bytes = public_keys.len().to_le_bytes();
        let slot_bytes = slot.to_le_bytes();
        let dummy = crate::shadow_cost::fill_fake_proof(
            crate::shadow_cost::fake_proof_size(),
            &[&message.0, &slot_bytes, &count_bytes],
        );
        crate::shadow_cost::sleep(crate::shadow_cost::aggregate_delay(agg_n));
        return Ok(dummy);
    }

    let raw_xmss = raw_xmss_inputs(public_keys, signatures, message, slot);

    let proof = prove(move || aggregate(&[], raw_xmss, vec![], &[], None, LOG_INV_RATE))
        .map_err(aggregation_failed)?;

    compress_to_byte_list(&proof)
}

/// Aggregate both existing Type-1 proofs (children) and raw XMSS signatures.
///
/// Existing Type-1s are reused as recursive children; raw XMSS are mixed in.
/// All inputs must bind to the same `(message, slot)`.
///
/// Requires at least one raw signature OR at least 2 children. A lone child is
/// already a valid Type-1; further aggregation is wasted work.
pub fn aggregate_mixed(
    children: Vec<(Vec<ValidatorPublicKey>, ByteList512KiB)>,
    raw_public_keys: Vec<ValidatorPublicKey>,
    raw_signatures: Vec<ValidatorSignature>,
    message: &H256,
    slot: u32,
) -> Result<ByteList512KiB, AggregationError> {
    if raw_public_keys.len() != raw_signatures.len() {
        return Err(AggregationError::CountMismatch(
            raw_public_keys.len(),
            raw_signatures.len(),
        ));
    }
    if raw_public_keys.is_empty() && children.len() < 2 {
        return Err(AggregationError::InsufficientChildren(children.len()));
    }

    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        let agg_n = raw_public_keys.len();
        let count_bytes = raw_public_keys.len().to_le_bytes();
        let slot_bytes = slot.to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![&message.0, &slot_bytes];
        for (_, proof) in &children {
            parts.push(proof.iter().as_slice());
        }
        parts.push(&count_bytes);
        let dummy =
            crate::shadow_cost::fill_fake_proof(crate::shadow_cost::fake_proof_size(), &parts);
        crate::shadow_cost::sleep(crate::shadow_cost::aggregate_delay(agg_n));
        return Ok(dummy);
    }

    let children_native = decompress_children(children, message, slot)?;
    let raw_xmss = raw_xmss_inputs(raw_public_keys, raw_signatures, message, slot);

    let proof =
        prove(move || aggregate(&children_native, raw_xmss, vec![], &[], None, LOG_INV_RATE))
            .map_err(aggregation_failed)?;

    compress_to_byte_list(&proof)
}

/// Recursively aggregate two or more already-aggregated Type-1 proofs into one.
///
/// All children must bind to the same `(message, slot)`. Used during block
/// building to compact multiple proofs sharing an `AttestationData`.
pub fn aggregate_proofs(
    children: Vec<(Vec<ValidatorPublicKey>, ByteList512KiB)>,
    message: &H256,
    slot: u32,
) -> Result<ByteList512KiB, AggregationError> {
    if children.len() < 2 {
        return Err(AggregationError::InsufficientChildren(children.len()));
    }

    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        let agg_n = children.len();
        let slot_bytes = slot.to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![&message.0, &slot_bytes];
        for (_, proof) in &children {
            parts.push(proof.iter().as_slice());
        }
        let dummy =
            crate::shadow_cost::fill_fake_proof(crate::shadow_cost::fake_proof_size(), &parts);
        crate::shadow_cost::sleep(crate::shadow_cost::aggregate_delay(agg_n));
        return Ok(dummy);
    }

    let children_native = decompress_children(children, message, slot)?;

    let proof = prove(move || aggregate(&children_native, vec![], vec![], &[], None, LOG_INV_RATE))
        .map_err(aggregation_failed)?;

    compress_to_byte_list(&proof)
}

/// Verify a Type-1 aggregated signature proof.
///
/// Cryptographically verifies that every `public_key` signed `message` at `slot`.
///
/// The binding is checked by being supplied: `(message, slot)` and the key set
/// go into the signer set the proof's digest commits to, so a proof reused from
/// another binding context fails inside the SNARK verifier rather than at a
/// field compare ahead of it.
pub fn verify_aggregated_signature(
    proof_data: &ByteList512KiB,
    public_keys: Vec<ValidatorPublicKey>,
    message: &H256,
    slot: u32,
) -> Result<(), VerificationError> {
    // Skip the real verifier under fake-XMSS; otherwise verify for real.
    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        let verify_n = public_keys.len();
        // Model verify cost on the virtual clock (no-op unless a rate is set).
        crate::shadow_cost::sleep(crate::shadow_cost::verify_delay(verify_n));
        return Ok(());
    }

    let keys = one_group(message, slot, &public_keys);
    let sig = EthereumProof::from_bytes_without_pubkeys(proof_data.iter().as_slice(), keys)
        .map_err(|_| VerificationError::DeserializationFailed)?;

    sig.verify()
        .map_err(|err| VerificationError::VerificationFailed(format!("{err:?}")))
}

// =====================================================================
// Type-2 merge / verify / split (block-level merged proofs)
// =====================================================================

/// Merge many independent Type-1 multi-signatures into a single Type-2 proof.
///
/// Each input is `(claim, type_1_proof_bytes)` where the bytes are the
/// `to_bytes_without_pubkeys()` form of an aggregate over exactly that claim.
///
/// The returned blob is the `to_bytes_without_pubkeys()` form of the merged
/// aggregate, whose signer set is the union of the claims grouped by
/// `(slot, message)`. A verifier decoding it back needs the same claims, in any
/// order: [`wire_keys`] puts them back into leanVM's order.
///
/// Two claims at one slot under different messages merge like any other pair,
/// each into its own group. That is what a block carries whenever validators
/// disagree inside a slot, so it is the ordinary case, not an edge one.
pub fn merge_type_1s_into_type_2(
    type_1s: Vec<(SignerSet, ByteList512KiB)>,
) -> Result<ByteList512KiB, AggregationError> {
    merge_type_1s_and_raw_into_type_2(type_1s, Vec::new())
}

/// Merge Type-1 multi-signatures and raw XMSS signatures into a single Type-2
/// proof in one SNARK call.
///
/// `leanvm::aggregate` handles both recursive child proofs and raw XMSS
/// signatures in a single proof, avoiding a separate singleton Type-1 wrap for
/// raw signatures such as the block proposer's signature.
pub fn merge_type_1s_and_raw_into_type_2(
    type_1s: Vec<(SignerSet, ByteList512KiB)>,
    raw: Vec<RawXmssClaim>,
) -> Result<ByteList512KiB, AggregationError> {
    if type_1s.is_empty() && raw.is_empty() {
        return Err(AggregationError::EmptyInput);
    }

    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        let merge_n = type_1s.len();
        let agg_n = raw.len();
        let child_count_bytes = merge_n.to_le_bytes();
        let raw_count_bytes = agg_n.to_le_bytes();
        let raw_slots: Vec<[u8; 4]> = raw.iter().map(|c| c.slot.to_le_bytes()).collect();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(merge_n + raw.len() * 2 + 2);
        for (_, proof) in &type_1s {
            parts.push(proof.iter().as_slice());
        }
        for (claim, slot_bytes) in raw.iter().zip(&raw_slots) {
            parts.push(&claim.message.0);
            parts.push(slot_bytes);
        }
        parts.push(&child_count_bytes);
        parts.push(&raw_count_bytes);
        let dummy =
            crate::shadow_cost::fill_fake_proof(crate::shadow_cost::fake_proof_size(), &parts);
        crate::shadow_cost::sleep(
            crate::shadow_cost::merge_delay(merge_n) + crate::shadow_cost::aggregate_delay(agg_n),
        );
        return Ok(dummy);
    }

    let type_1s_native: Vec<EthereumProof> = type_1s
        .iter()
        .enumerate()
        .map(|(index, (claim, proof_bytes))| {
            let keys = one_group(&claim.message, claim.slot, &claim.public_keys);
            EthereumProof::from_bytes_without_pubkeys(proof_bytes.iter().as_slice(), keys)
                .map_err(|_| AggregationError::ChildDeserializationFailed(index))
        })
        .collect::<Result<_, _>>()?;

    let raw_xmss: RawXmss = raw
        .into_iter()
        .map(|claim| {
            (
                claim.public_key.into_inner(),
                claim.slot,
                claim.message.0,
                claim.signature.into_inner(),
            )
        })
        .collect();

    let merged =
        prove(move || aggregate(&type_1s_native, raw_xmss, vec![], &[], None, LOG_INV_RATE))
            .map_err(aggregation_failed)?;

    compress_to_byte_list(&merged)
}

/// Verify a Type-2 merged proof against the claims the caller expects it to carry.
///
/// The claims are rebuilt from the block body, grouped by `(slot, message)`
/// into the signer set the proof's digest commits to, so a proof over other
/// keys, other messages or other slots fails the SNARK verifier.
pub fn verify_type_2_signature(
    proof_data: &[u8],
    components: &[SignerSet],
) -> Result<(), VerificationError> {
    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        return Ok(());
    }

    let keys = wire_keys(components);
    let sig = EthereumProof::from_bytes_without_pubkeys(proof_data, keys)
        .map_err(|_| VerificationError::DeserializationFailed)?;

    sig.verify()
        .map_err(|err| VerificationError::VerificationFailed(format!("{err:?}")))
}

/// Narrow a Type-2 merged proof down to the single claim bound to `message`,
/// yielding a Type-1 for it. Generates a fresh SNARK; expensive.
///
/// Mirrors leanSpec PR #717 `split_multi_message_aggregate_by_message`: the
/// caller supplies the expected message (an attestation data root or the block
/// root) and the wrapper narrows the aggregate to the unique slot carrying it.
/// leanVM does this by re-aggregating the parent with a declaration of what to
/// keep, so the result is a proof over that group alone.
///
/// `components` gives every claim the parent carries, in any order; they are not
/// on the wire, so decoding needs them all even though only one survives.
pub fn split_type_2_by_message(
    proof_data: &[u8],
    components: &[SignerSet],
    message: &H256,
) -> Result<ByteList512KiB, AggregationError> {
    #[cfg(feature = "shadow-integration")]
    if crate::shadow_cost::fake_xmss() {
        return Ok(crate::shadow_cost::fill_fake_proof(
            crate::shadow_cost::fake_proof_size(),
            &[proof_data, &message.0],
        ));
    }

    let keys = wire_keys(components);
    let type_2 = EthereumProof::from_bytes_without_pubkeys(proof_data, keys)
        .map_err(|_| AggregationError::DeserializationFailed)?;

    // Groups are keyed on `(epoch, message)`, so a message that appears at all
    // appears in exactly one group unless two slots signed the very same bytes.
    let mut matches = type_2
        .xmss_signers()
        .iter()
        .filter(|group| group.message == message.0);
    let group = match (matches.next(), matches.next()) {
        (Some(group), None) => group.clone(),
        (None, _) => return Err(AggregationError::UnknownMessage),
        (Some(_), Some(_)) => return Err(AggregationError::MultipleMessages),
    };

    let kept = SignatureClaims {
        xmss: vec![group],
        sphincs: Vec::new(),
    };

    let component = prove(move || {
        // No blobs: ethlambda makes no LeanDA claim, so the selection publishes the
        // one signature group and no DA roots.
        let declare = ClaimSelection {
            signatures: &kept,
            da_commitments: &[],
        };
        aggregate(&[type_2], vec![], vec![], &[], Some(declare), LOG_INV_RATE)
    })
    .map_err(aggregation_failed)?;

    compress_to_byte_list(&component)
}

#[cfg(test)]
mod tests {
    use super::*;
    use leanvm::xmss::{Encode as _, key_gen_from_seed};

    /// Generate a test keypair and sign a message.
    ///
    /// Note: This is slow because XMSS key generation is computationally expensive.
    fn generate_keypair_and_sign(
        seed: u64,
        first_slot: u32,
        signing_slot: u32,
        message: &H256,
    ) -> (ValidatorPublicKey, ValidatorSignature) {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());

        // Small slot range (starting at `first_slot` and covering the signing
        // slot) for fast key generation.
        let (sk, pk) =
            key_gen_from_seed(seed_bytes, first_slot, first_slot + 63).expect("valid slot range");

        let sig = xmss::sign(&sk, &message.0, signing_slot).expect("sign");

        // Convert to ethlambda types via SSZ wire bytes.
        let validator_pk = ValidatorPublicKey::from_bytes(&pk.as_ssz_bytes()).unwrap();
        let validator_sig = ValidatorSignature::from_bytes(&sig.as_ssz_bytes()).unwrap();

        (validator_pk, validator_sig)
    }

    /// Stands in for the startup call every binary makes. Without it the prover panics
    /// on the missing aggregation bytecode.
    fn init() {
        init_leanvm(false);
    }

    /// A claim over one validator, the shape every Type-2 component takes here.
    fn claim(message: H256, slot: u32, pk: &ValidatorPublicKey) -> SignerSet {
        SignerSet::new(message, slot, vec![pk.clone()])
    }

    #[test]
    #[ignore = "slow: compiles the leanVM aggregation bytecode (needs a release-sized stack)"]
    fn test_setup_is_idempotent() {
        // Should not panic when called multiple times. The first call compiles
        // the self-referential aggregation bytecode; subsequent calls are cheap
        // (`OnceLock::get_or_init`).
        init_leanvm(false);
        init_leanvm(false);
    }

    /// The arena bound rests on this: however many threads ask for a proof, one
    /// thread runs them all, and it is none of the askers.
    #[test]
    fn prove_runs_every_job_on_one_thread() {
        let askers: Vec<_> = (0..4)
            .map(|_| {
                thread::spawn(|| {
                    let asker = thread::current().id();
                    let prover = prove(|| thread::current().id());
                    (asker, prover)
                })
            })
            .collect();
        let ids: Vec<_> = askers
            .into_iter()
            .map(|asker| asker.join().expect("asker thread"))
            .collect();

        let prover = ids[0].1;
        assert!(ids.iter().all(|&(_, id)| id == prover));
        assert!(ids.iter().all(|&(asker, _)| asker != prover));
        assert_ne!(thread::current().id(), prover);
    }

    /// A panicking job reaches its caller, and the prover thread outlives it.
    #[test]
    fn prove_reraises_a_panic_and_keeps_proving() {
        let before = prove(|| thread::current().id());

        let outcome = panic::catch_unwind(|| prove(|| panic!("bad proof")));
        let payload = outcome.expect_err("the job's panic reaches the caller");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"bad proof"));

        assert_eq!(prove(|| thread::current().id()), before);
    }

    /// The claim list a decode rebuilds has to match what was aggregated, and
    /// the shapes leanVM's signer set requires are this wrapper's job: one group
    /// per `(slot, message)`, keys sorted and deduplicated, groups sorted.
    #[test]
    fn wire_keys_unions_keys_sharing_a_group_and_sorts() {
        let pk = |byte: u8| {
            ValidatorPublicKey::from_bytes(&[byte; 32]).expect("any 32 bytes decode as a pubkey")
        };
        let msg_a = H256::from([0xaau8; 32]);
        let msg_b = H256::from([0xbbu8; 32]);

        // Slot 9 twice (keys unioned) and slot 4 once, handed over out of order.
        let components = vec![
            SignerSet::new(msg_b, 9, vec![pk(3), pk(1)]),
            SignerSet::new(msg_a, 4, vec![pk(2)]),
            SignerSet::new(msg_b, 9, vec![pk(1), pk(2)]),
        ];
        let claims = wire_keys(&components);
        let groups = &claims.xmss;

        assert!(claims.sphincs.is_empty(), "ethlambda signs XMSS only");
        let slots: Vec<u32> = groups.iter().map(|group| group.epoch).collect();
        assert_eq!(slots, vec![4, 9], "groups sorted by slot");
        assert_eq!(groups[0].message, msg_a.0);
        assert_eq!(groups[1].message, msg_b.0);
        assert_eq!(groups[0].keys.len(), 1);
        // Keys 1, 2, 3 unioned across the two slot-9 claims, deduplicated.
        assert_eq!(groups[1].keys.len(), 3);
        assert!(
            groups[1].keys.windows(2).all(|w| w[0] < w[1]),
            "keys strictly sorted"
        );
    }

    /// Two validators disagreeing inside one slot is routine, not equivocation:
    /// they attest moments apart and justification can advance in between, so a
    /// proposer packing that slot has two distinct `AttestationData` to carry.
    /// leanVM keys its groups on `(epoch, message)` and takes both, so the
    /// wrapper builds both groups instead of rejecting the pair.
    #[test]
    fn wire_keys_keeps_two_messages_at_one_slot() {
        let pk = |byte: u8| {
            ValidatorPublicKey::from_bytes(&[byte; 32]).expect("any 32 bytes decode as a pubkey")
        };
        let msg_low = H256::from([0x11u8; 32]);
        let msg_high = H256::from([0x22u8; 32]);

        // Slot 6 under two messages, larger message first, plus a later slot: no
        // part of the expected order is the input order.
        let components = vec![
            SignerSet::new(msg_high, 6, vec![pk(9)]),
            SignerSet::new(msg_low, 6, vec![pk(4), pk(2)]),
            SignerSet::new(msg_low, 8, vec![pk(1)]),
        ];
        let claims = wire_keys(&components);
        let groups = &claims.xmss;

        let shape: Vec<(u32, [u8; 32])> = groups
            .iter()
            .map(|group| (group.epoch, group.message))
            .collect();
        assert_eq!(
            shape,
            vec![(6, msg_low.0), (6, msg_high.0), (8, msg_low.0)],
            "one group per (slot, message), strictly increasing on the pair"
        );
        // The digest is over this structure, so each claim's keys have to land in
        // its own group and nowhere else.
        let sizes: Vec<usize> = groups.iter().map(|group| group.keys.len()).collect();
        assert_eq!(
            sizes,
            vec![2, 1, 1],
            "keys follow their own (slot, message)"
        );
    }

    #[test]
    #[ignore = "too slow"]
    fn test_aggregate_single_signature() {
        init();
        let message = H256::from([42u8; 32]);
        let slot = 10u32;

        let (pk, sig) = generate_keypair_and_sign(1, 5, slot, &message);

        let result = aggregate_signatures(vec![pk.clone()], vec![sig], &message, slot);
        assert!(result.is_ok(), "Aggregation failed: {:?}", result.err());

        let proof_data = result.unwrap();

        // Verify the aggregated signature
        let verify_result =
            verify_aggregated_signature(&proof_data, vec![pk.clone()], &message, slot);
        assert!(
            verify_result.is_ok(),
            "Verification failed: {:?}",
            verify_result.err()
        );
    }

    #[test]
    #[ignore = "too slow"]
    fn test_aggregate_multiple_signatures() {
        init();
        let message = H256::from([42u8; 32]);
        let slot = 15u32;

        // Generate 3 keypairs whose ranges all cover the signing slot.
        let configs = vec![
            (1u64, 5u32),  // seed, first signable slot
            (2u64, 8u32),  // seed, first signable slot
            (3u64, 10u32), // seed, first signable slot
        ];

        let mut pubkeys = Vec::new();
        let mut signatures = Vec::new();

        for (seed, first_slot) in configs {
            let (pk, sig) = generate_keypair_and_sign(seed, first_slot, slot, &message);
            pubkeys.push(pk);
            signatures.push(sig);
        }

        let result = aggregate_signatures(pubkeys.clone(), signatures, &message, slot);
        assert!(result.is_ok(), "Aggregation failed: {:?}", result.err());

        let proof_data = result.unwrap();

        // Verify the aggregated signature
        let verify_result = verify_aggregated_signature(&proof_data, pubkeys, &message, slot);
        assert!(
            verify_result.is_ok(),
            "Verification failed: {:?}",
            verify_result.err()
        );
    }

    #[test]
    #[ignore = "too slow"]
    fn test_verify_wrong_message_fails() {
        init();
        let message = H256::from([42u8; 32]);
        let wrong_message = H256::from([43u8; 32]);
        let slot = 10u32;

        let (pk, sig) = generate_keypair_and_sign(1, 5, slot, &message);

        let proof_data = aggregate_signatures(vec![pk.clone()], vec![sig], &message, slot).unwrap();

        // Verify with wrong message should fail
        let verify_result =
            verify_aggregated_signature(&proof_data, vec![pk.clone()], &wrong_message, slot);
        assert!(
            verify_result.is_err(),
            "Verification should have failed with wrong message"
        );
    }

    #[test]
    #[ignore = "too slow"]
    fn test_verify_wrong_slot_fails() {
        init();
        let message = H256::from([42u8; 32]);
        let slot = 10u32;
        let wrong_slot = 11u32;

        let (pk, sig) = generate_keypair_and_sign(1, 5, slot, &message);

        let proof_data = aggregate_signatures(vec![pk.clone()], vec![sig], &message, slot).unwrap();

        // Verify with wrong slot should fail
        let verify_result =
            verify_aggregated_signature(&proof_data, vec![pk.clone()], &message, wrong_slot);
        assert!(
            verify_result.is_err(),
            "Verification should have failed with wrong slot"
        );
    }

    /// The signer set is not carried on the wire, so it is the caller-supplied
    /// set that binds a proof to its participants. Supplying a different set of
    /// the same size must be rejected: the proof commits to a hash of the set,
    /// so it fails inside the SNARK verifier rather than at decode.
    #[test]
    #[ignore = "too slow"]
    fn test_verify_wrong_pubkey_set_fails() {
        init();
        let message = H256::from([42u8; 32]);
        let slot = 10u32;

        let (pk, sig) = generate_keypair_and_sign(1, 5, slot, &message);
        let (other_pk, _) = generate_keypair_and_sign(2, 5, slot, &message);

        let proof_data = aggregate_signatures(vec![pk], vec![sig], &message, slot).unwrap();

        let verify_result =
            verify_aggregated_signature(&proof_data, vec![other_pk], &message, slot);
        assert!(
            verify_result.is_err(),
            "Verification should have failed with a different signer set"
        );
    }

    /// End-to-end Type-2 round-trip: produce two Type-1s (different (msg, slot)),
    /// merge them into a Type-2, verify the Type-2, then split out one component
    /// and verify it as a Type-1.
    #[test]
    #[ignore = "too slow"]
    fn test_type_2_merge_verify_split_round_trip() {
        init();
        let msg_a = H256::from([0x11u8; 32]);
        let msg_b = H256::from([0x22u8; 32]);
        let slot_a: u32 = 7;
        let slot_b: u32 = 11;

        let (pk_a, sig_a) = generate_keypair_and_sign(101, 5, slot_a, &msg_a);
        let (pk_b, sig_b) = generate_keypair_and_sign(102, 5, slot_b, &msg_b);

        let pa = aggregate_signatures(vec![pk_a.clone()], vec![sig_a], &msg_a, slot_a).unwrap();
        let pb = aggregate_signatures(vec![pk_b.clone()], vec![sig_b], &msg_b, slot_b).unwrap();

        let components = vec![claim(msg_a, slot_a, &pk_a), claim(msg_b, slot_b, &pk_b)];
        let merged = merge_type_1s_into_type_2(vec![
            (components[0].clone(), pa),
            (components[1].clone(), pb),
        ])
        .expect("merge");

        verify_type_2_signature(merged.iter().as_slice(), &components).expect("verify type-2");

        let split =
            split_type_2_by_message(merged.iter().as_slice(), &components, &msg_a).expect("split");

        verify_aggregated_signature(&split, vec![pk_a], &msg_a, slot_a).expect("verify split");
    }

    /// The interop case, end to end: one slot, two validators, two different
    /// messages. The build path has always allowed it, since it hands leanVM one
    /// claim at a time and leanVM groups by `(epoch, message)`; this pins the
    /// verify path to the same reading, digest included.
    ///
    /// The claims are handed over with the larger message first, the way a block
    /// body orders them: nothing about a block sorts its attestations. Only the
    /// `(epoch, message)` sort inside [`wire_keys`] puts them back in leanVM's
    /// canonical order. Sorting on the epoch alone leaves this pair as it came
    /// in, and the decode then turns a perfectly valid proof away.
    #[test]
    #[ignore = "too slow"]
    fn test_type_2_two_messages_at_one_slot_round_trip() {
        init();
        let msg_low = H256::from([0x11u8; 32]);
        let msg_high = H256::from([0x22u8; 32]);
        let slot: u32 = 9;

        // Two keys, so neither signs twice at one slot: XMSS one-time-signature
        // safety is per key, and two validators disagreeing reuses nothing.
        let (pk_low, sig_low) = generate_keypair_and_sign(201, 5, slot, &msg_low);
        let (pk_high, sig_high) = generate_keypair_and_sign(202, 5, slot, &msg_high);

        let p_low =
            aggregate_signatures(vec![pk_low.clone()], vec![sig_low], &msg_low, slot).unwrap();
        let p_high =
            aggregate_signatures(vec![pk_high.clone()], vec![sig_high], &msg_high, slot).unwrap();

        let components = vec![
            claim(msg_high, slot, &pk_high),
            claim(msg_low, slot, &pk_low),
        ];
        let merged = merge_type_1s_into_type_2(vec![
            (components[0].clone(), p_high),
            (components[1].clone(), p_low),
        ])
        .expect("merge");

        verify_type_2_signature(merged.iter().as_slice(), &components)
            .expect("verify type-2 over two messages at one slot");
    }

    #[test]
    fn merge_type_1s_and_raw_rejects_empty_input() {
        let err = merge_type_1s_and_raw_into_type_2(vec![], vec![])
            .expect_err("empty input must be rejected");
        assert!(matches!(err, AggregationError::EmptyInput));
    }

    /// Merging an attestation Type-1 proof together with a raw proposer XMSS
    /// signature in a single SNARK call produces a Type-2 proof that verifies
    /// identically to wrapping the proposer signature first.
    #[test]
    #[ignore = "too slow"]
    fn test_merge_type_1s_and_raw_into_type_2_round_trip() {
        init();
        let att_msg = H256::from([0x11u8; 32]);
        let block_msg = H256::from([0x22u8; 32]);
        let att_slot: u32 = 7;
        let block_slot: u32 = 8;

        let (att_pk, att_sig) = generate_keypair_and_sign(301, 5, att_slot, &att_msg);
        let (prop_pk, prop_sig) = generate_keypair_and_sign(302, 5, block_slot, &block_msg);

        let att_type_1 =
            aggregate_signatures(vec![att_pk.clone()], vec![att_sig], &att_msg, att_slot)
                .expect("type-1 attestation");

        let att_claim = claim(att_msg, att_slot, &att_pk);
        let prop_claim = RawXmssClaim::new(block_msg, block_slot, prop_pk.clone(), prop_sig);

        let merged = merge_type_1s_and_raw_into_type_2(
            vec![(att_claim.clone(), att_type_1)],
            vec![prop_claim],
        )
        .expect("single-snark type-2 merge with raw proposer");

        let expected_components = vec![att_claim, claim(block_msg, block_slot, &prop_pk)];
        verify_type_2_signature(merged.iter().as_slice(), &expected_components)
            .expect("verify type-2 built from type-1 + raw");
    }
}
