//! The chain actor's measurement hooks (`--telemetry-events`): a beacon
//! block's `cl` import stage, and a PQ block import's `orbit` ordinary
//! attestation signature verification.

use ethlambda_state_transition::beacon::observation::{
    AttestationSignatureObserver, SignatureOutcome, SignaturePhase,
};
use ethlambda_telemetry::pq_events::{
    Stamp,
    cl::{self, Correlation},
    orbit::{self, Phase, PhaseEnd, Verification},
};
use ethlambda_types::beacon::containers::SignedBeaconBlock;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::primitives::H256;

/// Whether a PQ block import's verification is measured: what a caller asks
/// before any lookup it would make only for the record.
pub(crate) fn verification_measured() -> bool {
    orbit::is_enabled()
}

/// Record that `block` is held before its import could check anything: for
/// its parent, its parent's payload, or its slot to start. An attempt of its
/// own, which the import it gets once released does not continue.
pub(crate) fn block_deferred(
    block: &SignedBeaconBlock,
    block_root: H256,
    correlation: Option<Correlation>,
) {
    if let Some(mut watch) = VerificationWatch::start(block, block_root, correlation) {
        watch.defer();
    }
}

/// Record that `block` was refused before its import could check anything
/// (its slot too far ahead, or a precheck before it waits for its parent):
/// a `not_reached`/`early_gate` attempt.
pub(crate) fn block_refused_early(
    block: &SignedBeaconBlock,
    block_root: H256,
    correlation: Option<Correlation>,
) {
    drop(VerificationWatch::start(block, block_root, correlation));
}

/// One PQ block import's verification record, emitted once, when this is
/// dropped: wherever `process_block` returns, the import has resolved.
pub(crate) struct VerificationWatch {
    observer: AttestationSignatureObserver,
    slot: u64,
    block_root: H256,
    correlation: Option<Correlation>,
    deferred: bool,
}

impl VerificationWatch {
    /// Watch `block`'s import, while the `orbit` profile is on and the block
    /// is a PQ block, the one fork whose ordinary attestation signatures the
    /// profile measures.
    pub(crate) fn start(
        block: &SignedBeaconBlock,
        block_root: H256,
        correlation: Option<Correlation>,
    ) -> Option<Self> {
        (orbit::is_enabled() && block.fork_name() == ForkName::Pq).then(|| Self {
            observer: AttestationSignatureObserver::default(),
            slot: block.slot(),
            block_root,
            correlation,
            deferred: false,
        })
    }

    /// The observer this import's transition reports to.
    pub(crate) fn observer(&self) -> &AttestationSignatureObserver {
        &self.observer
    }

    /// The import stopped on a hold (data, an execution verdict), not on a
    /// failure.
    pub(crate) fn defer(&mut self) {
        self.deferred = true;
    }
}

impl Drop for VerificationWatch {
    fn drop(&mut self) {
        let phase = phase(self.observer.phase());
        orbit::block_verification(&Verification {
            slot: self.slot,
            block_root: self.block_root.0,
            cl_processing: cl::processing_attempt(self.correlation),
            phase,
            deferred: self.deferred,
        });
    }
}

fn phase(observed: SignaturePhase) -> Phase {
    Phase {
        input_signatures: observed.input_signatures,
        fresh_verifications: observed.fresh_verifications,
        started: observed.started.map(Stamp::from),
        finished: observed.finished.map(Stamp::from),
        end: match observed.outcome {
            SignatureOutcome::NotReached => PhaseEnd::NotReached,
            SignatureOutcome::Valid => PhaseEnd::Valid,
            SignatureOutcome::Invalid => PhaseEnd::Invalid,
            SignatureOutcome::CutShort => PhaseEnd::Failed,
            SignatureOutcome::Unavailable => PhaseEnd::BackendError,
        },
    }
}

/// Report a new beacon block's import stage: `imported` is whether
/// `on_block_speculative` committed it. Only a block of a fork with payload
/// envelopes is one of the `cl` profile's objects.
pub(crate) fn block_imported(
    block_slot: u64,
    proposer_index: u64,
    fork: ForkName,
    block_root: H256,
    correlation: Option<Correlation>,
    imported: bool,
) {
    if !cl::is_enabled() || !fork.has_payload_envelopes() {
        return;
    }
    let object = cl::Object::Block {
        slot: block_slot,
        root: Some(block_root.0),
        proposer_index,
    };
    let outcome = if imported {
        cl::StageOutcome::Success
    } else {
        // A consensus rule the block broke: storage failures panic.
        cl::StageOutcome::InvalidObject
    };
    cl::stage(&object, correlation, cl::Stage::Import, outcome);
}
