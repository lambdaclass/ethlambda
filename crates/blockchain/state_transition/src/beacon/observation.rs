//! Optional, per-call observations of PQ block construction and import, for
//! a caller that measures them (the node's `--telemetry-events=orbit`).
//!
//! Each is passed explicitly, to one call, and only by a caller that wants
//! it: the state transition and the packer neither read a global nor change
//! what they decide because one is present. Absent, nothing is collected,
//! nothing is allocated and no clock is read.

use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime};

/// A wall and monotonic reading taken together.
pub type Reading = (SystemTime, Instant);

fn now() -> Reading {
    (SystemTime::now(), Instant::now())
}

/// How one block's ordinary attestation signature phase ended, read from its
/// signature decisions alone.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SignatureOutcome {
    /// No signature was checked.
    #[default]
    NotReached,
    /// Every attestation's signatures verified, a block with none among them,
    /// whatever the block failed on after.
    Valid,
    /// A signature did not verify.
    Invalid,
    /// Some signatures verified, and a rule that is not one then ended the
    /// step before the rest were checked.
    CutShort,
    /// An attestation's signature checks could not run to a result (a key
    /// lookup failed).
    Unavailable,
}

/// What one block's ordinary attestation signature phase did, as observed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SignaturePhase {
    /// The block's ordinary attestation signature positions, known once the
    /// step visited every attestation.
    pub input_signatures: Option<u64>,
    /// Distinct positions whose XMSS verification began.
    pub fresh_verifications: u64,
    pub outcome: SignatureOutcome,
    /// When the deciding run's first attestation's signature checks began,
    /// its signing root still to compute. `None` when that run checked none.
    pub started: Option<Reading>,
    /// When the deciding run's outcome became known: the end of the check
    /// that found a bad signature, or of the last attestation's checks. `None`
    /// for an outcome no check settled (cut short by another rule, or a
    /// check that could not run).
    pub finished: Option<Reading>,
}

/// One run of a block's attestations step.
#[derive(Debug, Default, Clone, Copy)]
struct Run {
    /// The block's attestations.
    attestations: usize,
    visited: usize,
    /// Signature positions of the attestations visited.
    positions: u64,
    /// Positions whose verification began.
    verified: u64,
    /// Attestations whose every signature verified.
    passed: usize,
    /// An attestation's checks began and have no result yet.
    checking: bool,
    invalid: bool,
    /// When the run's first checks began.
    started: Option<Reading>,
    /// When its latest checks ended.
    ended: Option<Reading>,
}

#[derive(Debug, Default)]
struct Observed {
    /// The latest run of the step, `None` while it was not reached.
    run: Option<Run>,
    input_signatures: Option<u64>,
    /// The most positions any run reached. Every run checks the block's
    /// positions in the same order, so this counts each once, however many
    /// runs repeated it.
    furthest: u64,
}

/// Collects one block import's [`SignaturePhase`]. Interior mutability, so a
/// shared reference rides in [`super::stf::block::BlockProcessingOptions`]
/// like the other per-call collectors.
#[derive(Debug, Default)]
pub struct AttestationSignatureObserver {
    observed: Mutex<Observed>,
}

impl PartialEq for AttestationSignatureObserver {
    /// One observer is equal to itself alone: two observers of different
    /// calls never stand for each other.
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for AttestationSignatureObserver {}

impl AttestationSignatureObserver {
    fn with<T>(&self, update: impl FnOnce(&mut Observed) -> T) -> T {
        update(&mut self.observed.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn in_run(&self, update: impl FnOnce(&mut Run)) {
        self.with(|observed| {
            if let Some(run) = &mut observed.run {
                update(run);
            }
        });
    }

    /// The attestations step of a block's transition starts, over
    /// `attestations` of them. A transition run again (the import discarding a
    /// speculation) decides afresh, and adds no position an earlier run
    /// already counted.
    pub(crate) fn step_started(&self, attestations: usize) {
        self.with(|observed| {
            observed.run = Some(Run {
                attestations,
                ..Run::default()
            });
            if attestations == 0 {
                observed.input_signatures = Some(0);
            }
        });
    }

    /// The step takes up its next attestation, which carries `signatures`.
    pub(crate) fn attestation_visited(&self, signatures: usize) {
        self.with(|observed| {
            let Some(run) = &mut observed.run else {
                return;
            };
            run.visited += 1;
            run.positions += signatures as u64;
            if run.visited == run.attestations {
                observed.input_signatures = Some(run.positions);
            }
        });
    }

    /// The attestation's signature checks start.
    pub(crate) fn checks_started(&self) {
        self.in_run(|run| {
            run.checking = true;
            run.started.get_or_insert_with(now);
        });
    }

    /// One position's XMSS verification is about to begin.
    pub(crate) fn verifying(&self) {
        self.with(|observed| {
            let Some(run) = &mut observed.run else {
                return;
            };
            run.verified += 1;
            observed.furthest = observed.furthest.max(run.verified);
        });
    }

    /// The attestation's signature checks have their result.
    pub(crate) fn checks_ended(&self, valid: bool) {
        self.in_run(|run| {
            run.ended = Some(now());
            run.checking = false;
            run.invalid |= !valid;
            run.passed += usize::from(valid);
        });
    }

    /// The phase as the latest run decided it. Its interval is that run's
    /// alone: a run the import repeats (a discarded speculation) is the other
    /// side of the wait for the execution client's verdict, which no interval
    /// of the signatures may span.
    pub fn phase(&self) -> SignaturePhase {
        self.with(|observed| {
            let outcome = match &observed.run {
                None => SignatureOutcome::NotReached,
                Some(run) if run.invalid => SignatureOutcome::Invalid,
                Some(run) if run.passed == run.attestations => SignatureOutcome::Valid,
                Some(run) if run.checking => SignatureOutcome::Unavailable,
                Some(_) if observed.furthest == 0 => SignatureOutcome::NotReached,
                Some(_) => SignatureOutcome::CutShort,
            };
            let run = observed.run.unwrap_or_default();
            let settled = matches!(outcome, SignatureOutcome::Valid | SignatureOutcome::Invalid);
            SignaturePhase {
                input_signatures: observed.input_signatures,
                fresh_verifications: observed.furthest,
                outcome,
                started: run.started,
                finished: run.ended.filter(|_| settled),
            }
        })
    }
}

/// The candidates a packer call found valid and useful for the block, by
/// target-epoch role: selected, or left out by the group cap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Eligibility {
    pub core: u64,
    pub orbit: u64,
    /// Every ranked candidate was assessed: neither the total budget nor the
    /// orbit cap left one unlooked at.
    pub complete: bool,
}

/// What packing one PQ block's votes did, the attester slashings that share
/// their budget included, in the packer's own counting.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackingObservation {
    /// Around the choice of the attester slashings and the attestation
    /// packer, or the packer alone when nothing started it earlier.
    pub started: Option<Reading>,
    pub finished: Option<Reading>,
    /// The packer returned a result.
    pub completed: bool,
    /// `None`: it failed before it assessed any candidate.
    pub eligible: Option<Eligibility>,
    /// Ordinary signatures selected, by target-epoch role.
    pub selected_core: u64,
    pub selected_orbit: u64,
    /// Signatures of both indexed sides of the attester slashings the block
    /// carries, counted before any vote is ranked. `None`: nothing was
    /// packed.
    pub attester_slashing_signatures: Option<u64>,
    /// The ordinary signature budget the packer applied, fixed with the
    /// slashings. `None`: nothing was packed.
    pub ordinary_limit: Option<u64>,
}

impl PackingObservation {
    /// Packing starts now, unless it already had.
    pub fn start(&mut self) -> Reading {
        *self.started.get_or_insert_with(now)
    }

    pub(crate) fn finish(&mut self, completed: bool) {
        self.finished = Some(now());
        self.completed = completed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One attestation's checks: `verified` positions begun, then `result`
    /// (`None`: a check could not run).
    fn check(
        observer: &AttestationSignatureObserver,
        signatures: usize,
        verified: usize,
        result: Option<bool>,
    ) {
        observer.attestation_visited(signatures);
        observer.checks_started();
        for _ in 0..verified {
            observer.verifying();
        }
        if let Some(valid) = result {
            observer.checks_ended(valid);
        }
    }

    /// The phase's counts and outcome, its interval left out.
    fn counted(observer: &AttestationSignatureObserver) -> SignaturePhase {
        SignaturePhase {
            started: None,
            finished: None,
            ..observer.phase()
        }
    }

    fn phase(
        input_signatures: Option<u64>,
        fresh_verifications: u64,
        outcome: SignatureOutcome,
    ) -> SignaturePhase {
        SignaturePhase {
            input_signatures,
            fresh_verifications,
            outcome,
            started: None,
            finished: None,
        }
    }

    #[test]
    fn a_phase_is_judged_by_its_signatures_alone() {
        use SignatureOutcome::*;
        let observer = AttestationSignatureObserver::default();
        assert_eq!(counted(&observer), phase(None, 0, NotReached));
        observer.step_started(0);
        assert_eq!(counted(&observer), phase(Some(0), 0, Valid));

        // Every attestation passed: what fails after changes nothing.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        check(&observer, 3, 3, Some(true));
        assert_eq!(counted(&observer), phase(None, 3, CutShort));
        check(&observer, 2, 2, Some(true));
        assert_eq!(counted(&observer), phase(Some(5), 5, Valid));

        // The second signature of the first attestation is bad.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        check(&observer, 3, 2, Some(false));
        assert_eq!(counted(&observer), phase(None, 2, Invalid));

        // Another rule ends the step at the last attestation: every position
        // is known, and the first attestation's were checked.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        check(&observer, 3, 3, Some(true));
        observer.attestation_visited(4);
        assert_eq!(counted(&observer), phase(Some(7), 3, CutShort));

        // It does so at the first: nothing was checked.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        observer.attestation_visited(4);
        assert_eq!(counted(&observer), phase(None, 0, NotReached));

        // A check that could not run, with and without one before it.
        for verified in [0, 1] {
            let observer = AttestationSignatureObserver::default();
            observer.step_started(1);
            check(&observer, 2, verified, None);
            let expected = phase(Some(2), verified as u64, Unavailable);
            assert_eq!(counted(&observer), expected);
        }
    }

    /// The interval runs from the first attestation's checks to the check
    /// that settled the outcome, and is known only for an outcome a check
    /// settled.
    #[test]
    fn a_phase_spans_its_checks_to_the_one_that_settled_it() {
        let ordered = |phase: SignaturePhase| {
            let (started, finished) = (phase.started.unwrap(), phase.finished.unwrap());
            assert!(started.1 <= finished.1);
        };
        // Valid: from the first check to the last one's end.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        let before = Instant::now();
        check(&observer, 3, 3, Some(true));
        assert_eq!(observer.phase().finished, None, "not settled yet");
        check(&observer, 2, 2, Some(true));
        let after = Instant::now();
        let valid = observer.phase();
        ordered(valid);
        assert!(before <= valid.started.unwrap().1 && valid.finished.unwrap().1 <= after);

        // Invalid: settled by the bad signature's check.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        check(&observer, 3, 2, Some(false));
        ordered(observer.phase());

        // An empty block runs no check: no interval.
        let observer = AttestationSignatureObserver::default();
        observer.step_started(0);
        assert_eq!(observer.phase().started, None);
        assert_eq!(observer.phase().finished, None);

        // Cut short by another rule, and a check that could not run: begun,
        // with no check that settled the outcome.
        for result in [Some(true), None] {
            let observer = AttestationSignatureObserver::default();
            observer.step_started(2);
            check(&observer, 3, 3, result);
            observer.attestation_visited(2);
            let phase = observer.phase();
            assert!(phase.started.is_some());
            assert_eq!(phase.finished, None);
        }
    }

    /// A rerun's interval is its own: the first run's start is not kept.
    #[test]
    fn a_rerun_is_timed_on_its_own() {
        let observer = AttestationSignatureObserver::default();
        observer.step_started(1);
        check(&observer, 2, 2, Some(true));
        let first = observer.phase().started.unwrap();
        observer.step_started(1);
        assert_eq!(observer.phase().started, None);
        let rerun_began = Instant::now();
        check(&observer, 2, 2, Some(true));
        let rerun = observer.phase();
        assert!(first.1 <= rerun_began && rerun_began <= rerun.started.unwrap().1);
        assert!(rerun.finished.is_some());
    }

    /// A second run repeats the first one's positions before it reaches any
    /// of its own: each counts once, and what the first run verified is never
    /// lost.
    #[test]
    fn a_rerun_counts_only_positions_no_run_had_reached() {
        use SignatureOutcome::*;
        let observer = AttestationSignatureObserver::default();
        observer.step_started(2);
        check(&observer, 3, 3, Some(true));
        observer.attestation_visited(2);
        assert_eq!(counted(&observer), phase(Some(5), 3, CutShort));
        // The rerun stops earlier, then another completes.
        observer.step_started(2);
        check(&observer, 3, 1, None);
        assert_eq!(counted(&observer), phase(Some(5), 3, Unavailable));
        observer.step_started(2);
        check(&observer, 3, 3, Some(true));
        check(&observer, 2, 2, Some(true));
        assert_eq!(counted(&observer), phase(Some(5), 5, Valid));
        // A whole repeat adds nothing.
        observer.step_started(2);
        check(&observer, 3, 3, Some(true));
        check(&observer, 2, 2, Some(true));
        assert_eq!(counted(&observer), phase(Some(5), 5, Valid));
    }
}
