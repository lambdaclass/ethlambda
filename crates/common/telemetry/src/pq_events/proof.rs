//! Per-native-call STARK proving lifecycle (`pq.operation_admitted` and
//! `pq.operation_completed`, `eth.telemetry/0.6`).
//!
//! `Plan` is entered on the synchronous worker thread executing a committee or
//! merge proving plan; `Call` wraps each individual `leanvm_prover::aggregate`
//! invocation inside `ethlambda_crypto::stark`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use serde_json::{Value, json};

use super::{Mode, Reference, duty, global};

thread_local! {
    static CURRENT: RefCell<Option<Rc<RefCell<State>>>> = const { RefCell::new(None) };
}

struct State {
    mode: Mode,
    workload: Value,
    duty: Option<(Reference, u64)>,
    plan: Reference,
    calls: u64,
    pending: Option<Value>,
    last: Option<Reference>,
    messages: BTreeMap<[u8; 32], u64>,
    drop_reason: &'static str,
    /// When the plan's inputs were fixed and handed to its executor, if
    /// before the plan started on its worker: the first call's `queued`.
    queued: Option<super::Point>,
}

/// Scope for one fixed-input proving plan on its blocking worker thread.
pub struct Plan {
    state: Rc<RefCell<State>>,
    previous: Option<Rc<RefCell<State>>>,
}

/// A finished prover call transferred across thread/await boundaries awaiting
/// consumer installation; dropping it records `discarded_late`.
pub struct Completion {
    record: Option<Value>,
    mode: Mode,
    operation: Option<Reference>,
}

impl Completion {
    /// The operation this completion closes.
    pub fn operation(&self) -> Option<Reference> {
        self.operation.clone()
    }

    pub fn ready(mut self, kind: &'static str) -> Option<Reference> {
        let recorder = global()?;
        let point = recorder.point();
        if let Some(mut record) = self.record.take() {
            record["ready"] = json!(point);
            record["terminal"] = json!(point);
            record["ready_kind"] = json!(kind);
            record["outcome"] = json!("success");
            record["reason"] = json!("none");
            if record["workload"]["kind"] == "merge" {
                record["plan_ready"] = json!(point);
            }
            recorder.emit("pq.operation_completed", &point, self.mode, record);
        }
        self.operation.take()
    }

    /// The result will never be installed, for a known reason: its consumer
    /// gave it up (`cancelled`).
    pub fn discard(mut self, outcome: &'static str, reason: &'static str) {
        self.close_unready(outcome, reason);
    }

    fn close_unready(&mut self, outcome: &'static str, reason: &'static str) {
        let Some(recorder) = global() else { return };
        if let Some(mut record) = self.record.take() {
            let point = recorder.point();
            record["terminal"] = json!(point);
            record["outcome"] = json!(outcome);
            record["reason"] = json!(reason);
            if record["workload"]["kind"] == "merge" {
                record["plan_ready"] = json!({ "missing": "not_reached" });
            }
            recorder.emit("pq.operation_completed", &point, self.mode, record);
        }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.close_unready("discarded_late", "deadline");
    }
}

impl Plan {
    pub fn new(mode: Mode, workload: Value, duty: Option<(Reference, u64)>) -> Option<Self> {
        let recorder = global()?;
        let state = Rc::new(RefCell::new(State {
            mode,
            workload,
            duty,
            plan: recorder.reference(),
            calls: 0,
            pending: None,
            last: None,
            messages: BTreeMap::new(),
            drop_reason: "other",
            queued: None,
        }));
        let previous = CURRENT.with(|current| current.replace(Some(Rc::clone(&state))));
        Some(Self { state, previous })
    }

    pub fn messages(&self, messages: impl IntoIterator<Item = ([u8; 32], u64)>) {
        self.state.borrow_mut().messages.extend(messages);
    }

    /// The plan's inputs were fixed and submitted to its executor at
    /// `queued`, before its worker started: the first call is admitted then,
    /// so its executor wait is part of its queue time.
    pub fn queued_at(&self, queued: super::Point) {
        self.state.borrow_mut().queued = Some(queued);
    }

    pub fn unfinished_reason(&self, reason: &'static str) {
        self.state.borrow_mut().drop_reason = reason;
    }

    pub fn set_claims(&self, claims: Value) {
        if let Some(record) = self.state.borrow_mut().pending.as_mut() {
            record["claims"] = claims;
        }
    }

    pub fn take_completion(&self) -> Option<Completion> {
        let mut state = self.state.borrow_mut();
        Some(Completion {
            record: Some(state.pending.take()?),
            mode: state.mode,
            operation: state.last.clone(),
        })
    }

    pub fn ready(&self, kind: &'static str) -> Option<Reference> {
        let recorder = global()?;
        let point = recorder.point();
        let mut state = self.state.borrow_mut();
        {
            let mut record = state.pending.take()?;
            record["ready"] = json!(point);
            record["terminal"] = json!(point);
            record["ready_kind"] = json!(kind);
            record["outcome"] = json!("success");
            record["reason"] = json!("none");
            if record["workload"]["kind"] == "merge" {
                record["plan_ready"] = json!(point);
            }
            recorder.emit("pq.operation_completed", &point, state.mode, record);
        }
        state.last.clone()
    }

    pub fn discard(&self, outcome: &'static str, reason: &'static str) {
        let Some(recorder) = global() else { return };
        let point = recorder.point();
        let mut state = self.state.borrow_mut();
        if let Some(mut record) = state.pending.take() {
            record["terminal"] = json!(point);
            record["outcome"] = json!(outcome);
            record["reason"] = json!(reason);
            if record["workload"]["kind"] == "merge" {
                record["plan_ready"] = json!({ "missing": "not_reached" });
            }
            recorder.emit("pq.operation_completed", &point, state.mode, record);
        }
    }
}

impl Drop for Plan {
    fn drop(&mut self) {
        let reason = self.state.borrow().drop_reason;
        self.discard("cancelled", reason);
        CURRENT.with(|current| {
            current.replace(self.previous.take());
        });
    }
}

/// One synchronous native prover invocation (`leanvm_prover::aggregate`).
pub struct Call {
    state: Rc<RefCell<State>>,
    record: Option<Value>,
}

impl Call {
    pub fn start(
        input_proofs: usize,
        raw_signatures: usize,
        messages: &[[u8; 32]],
    ) -> Option<Self> {
        let recorder = global()?;
        let state = CURRENT.with(|current| current.borrow().as_ref().cloned())?;
        let point = recorder.point();
        let mut plan = state.borrow_mut();
        if let Some(mut preceding) = plan.pending.take() {
            preceding["ready"] = json!(point);
            preceding["terminal"] = json!(point);
            preceding["ready_kind"] = json!("intermediate");
            preceding["outcome"] = json!("success");
            preceding["reason"] = json!("none");
            recorder.emit("pq.operation_completed", &point, plan.mode, preceding);
        }
        plan.calls = plan.calls.saturating_add(1);
        let mut workload = plan.workload.clone();
        if workload["kind"] == "merge" {
            workload["input_proofs"] = json!(input_proofs);
            workload["raw_signatures"] = json!(raw_signatures);
            workload["input_messages"] = json!(messages.len().max(1));
            let slots = messages
                .iter()
                .filter_map(|m| plan.messages.get(m).copied())
                .collect::<BTreeSet<_>>();
            if !slots.is_empty() {
                workload["vote_slots"] = json!(slots);
            } else if !workload["vote_slots"].is_array() {
                workload["vote_slots"] = json!([]);
            }
            workload["plan"] = json!(plan.plan);
            workload["plan_call_index"] = json!(plan.calls);
            let sequence = serde_json::from_value::<Reference>(workload["sequence"].clone()).ok();
            workload["attempt_index"] = json!(sequence.as_ref().and_then(duty::next_attempt)?);
        }
        let operation = recorder.reference();
        plan.last = Some(operation.clone());
        // A later call of the plan is queued as the one before it returns.
        let queued = plan.queued.take().unwrap_or_else(|| point.clone());
        let mut record = json!({
            "operation": operation,
            "workload": workload,
            "queued": queued,
        });
        if let Some((duty_ref, revision)) = &plan.duty {
            record["duty"] = json!(duty_ref);
            record["duty_revision"] = json!(revision);
        }
        recorder.emit("pq.operation_admitted", &queued, plan.mode, record.clone());
        record["started"] = json!(point);
        record["backend_finished"] = json!({ "missing": "not_reached" });
        record["ready"] = json!({ "missing": "not_reached" });
        record["timing_scope"] = json!("backend");
        drop(plan);
        Some(Self {
            state,
            record: Some(record),
        })
    }

    pub fn starting(&mut self) {
        if let Some(recorder) = global()
            && let Some(record) = &mut self.record
        {
            record["started"] = json!(recorder.point());
        }
    }

    pub fn backend_finished(&mut self) {
        if let Some(recorder) = global()
            && let Some(record) = &mut self.record
        {
            record["backend_finished"] = json!(recorder.point());
        }
    }

    pub fn returned(mut self, output_proof_bytes: usize) {
        if let Some(mut record) = self.record.take() {
            record["output_proof_bytes"] = json!(output_proof_bytes);
            self.state.borrow_mut().pending = Some(record);
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        let Some(recorder) = global() else { return };
        let Some(mut record) = self.record.take() else {
            return;
        };
        let terminal = recorder.point();
        record["terminal"] = json!(terminal);
        record["outcome"] = json!("failed");
        record["reason"] = json!("backend_error");
        if record["workload"]["kind"] == "merge" {
            record["plan_ready"] = json!({ "missing": "not_reached" });
        }
        recorder.emit(
            "pq.operation_completed",
            &terminal,
            self.state.borrow().mode,
            record,
        );
    }
}
