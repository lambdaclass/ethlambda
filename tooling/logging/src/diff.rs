//! `ethlambda logs diff`: what changed between two runs' logs.
//!
//! Each run (a `--log-dir` directory or one log file) is read once, in a
//! streaming pass, into a bounded [`RunSummary`]: identity, time span, error,
//! warning, reorg, optimistic-head and missed-duty counts, sync stages
//! (checkpoint sync, and every sync gate episode from syncing to synced, with
//! its slots per second), chain progress (head and finality, their lag,
//! peers), block import and Engine API latency percentiles, diagnostic codes
//! and the ordered milestones of the run. The two summaries give a
//! [`LogDiff`]: the identity fields that differ, per-stage, chain and
//! performance deltas, the codes new in B, gone in B or seen a different
//! number of times, and the first point where B's milestones part from A's.
//!
//! When either run was not read whole, the first divergence is
//! `divergence_inconclusive`: the events not read may hold an earlier one, or
//! the one found may come from them. Every output says so, the smallest one
//! included.
//!
//! The output fits a token budget the same way the digest does (see
//! [`crate::digest`]): the least important items are shed and the diff is
//! rendered again, so JSON output stays valid JSON. Every text is cleaned and
//! every output carries [`UNTRUSTED_DATA_POLICY`].

use std::{collections::BTreeMap, fmt::Write, str::FromStr};

use serde::Serialize;

use crate::{
    digest::{
        Identity, LatencyReservoir, LatencyStats, MilestoneFilter, ReorgTally, canonical_head_slot,
        cl_millis, clamp_budget, estimate_tokens, fcu_millis, finalized_slot, fingerprint, fork_of,
        import_millis, is_checkpoint_done, is_checkpoint_start, is_false, is_import_event,
        is_missed_duty, is_optimistic_event, is_startup_event, is_zero, milestone, reorg_depth,
        reorg_depth_text, round2, sync_gate, whole_line_u64, with_final_newline,
    },
    log_parser::{
        LineRef, LogEvent, LogLevel, LogSource, MAX_DIR_ENTRIES_SCANNED, MAX_DISCOVERED_LOG_FILES,
        MAX_LINE_BYTES, PathError, clean_text, parse_rfc3339_millis, scan_events,
    },
    state::NODE_STATE_FILE,
    taint::UNTRUSTED_DATA_POLICY,
};

pub use crate::digest::DEFAULT_BUDGET_TOKENS;

/// Stages kept per run.
pub const MAX_STAGES: usize = 64;
/// Codes and uncoded error shapes kept per run.
pub const MAX_CODES: usize = 128;
/// Milestones kept per run, from its start.
pub const MAX_RUN_MILESTONES: usize = 256;
const SHOWN_MESSAGE_BYTES: usize = 160;
const SHORT_MESSAGE_BYTES: usize = 48;
/// The identity fields two runs are compared on; the data directory is
/// shown but never a change in itself.
const COMPARED_IDENTITY: [&str; 6] = ["mode", "version", "commit", "network", "fork", "el_mode"];
/// The diff's `kind`.
pub const DIFF_KIND: &str = "ethlambda.logs.diff";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiffFormat {
    #[default]
    Markdown,
    Json,
    /// Tab-separated sections, one header row each.
    Columnar,
}

impl DiffFormat {
    pub const NAMES: &'static [&'static str] = &["markdown", "json", "columnar"];
}

impl FromStr for DiffFormat {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(DiffFormat::Markdown),
            "json" => Ok(DiffFormat::Json),
            "columnar" | "tsv" => Ok(DiffFormat::Columnar),
            _ => Err(format!(
                "unknown format '{}'; use one of {} (or md, tsv)",
                clean_text(text, 32),
                Self::NAMES.join(", ")
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiffOptions {
    pub run_a: LogSource,
    pub run_b: LogSource,
    pub budget_tokens: usize,
    pub format: DiffFormat,
}

/// One sync stage of a run: `checkpoint` (checkpoint sync), or `sync <n>`,
/// the run's `n`th sync gate episode from syncing to synced.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct StageSummary {
    pub stage: String,
    /// Whether the stage ended in the run; otherwise its numbers run to the
    /// last event read.
    pub completed: bool,
    pub elapsed_secs: Option<f64>,
    /// Head slots gained over the stage.
    pub slots: Option<u64>,
    pub slots_per_sec: Option<f64>,
    pub at: LineRef,
}

/// One diagnostic code (or uncoded error shape) of a run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct CodeSummary {
    pub level: LogLevel,
    pub count: u64,
    pub first_at: LineRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_ts: Option<String>,
    pub message: String,
}

/// A step in a run's ordered history.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RunMilestone {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    pub at: LineRef,
}

/// Head and finality at the end of a run, and its peers over the run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ChainProgress {
    pub head_slot: Option<u64>,
    pub finalized_slot: Option<u64>,
    pub finalized_epoch: Option<u64>,
    /// The last status heartbeat's head lag.
    pub head_lag_slots: Option<u64>,
    /// How far finality trails, in epochs, as the node's own status line
    /// last reported it (`finality_lag_epochs`, from the vitals' canonical
    /// view), never from an imported block, which may sit on a side branch.
    pub finality_lag_epochs: Option<u64>,
    pub peers_min: Option<f64>,
    pub peers_median: Option<f64>,
    pub peers_last: Option<f64>,
}

/// Everything compared of one run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RunSummary {
    pub identity: Identity,
    pub files: usize,
    pub lines: u64,
    pub events: u64,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub duration_secs: Option<f64>,
    pub errors: u64,
    pub warnings: u64,
    pub reorgs: u64,
    /// The deepest reorg as far as the run proves it
    /// ([`ReorgTally::deepest`]), and its kind (`exact`, `lower_bound`,
    /// `unknown`).
    pub max_reorg_depth: Option<u64>,
    pub max_reorg_depth_kind: Option<&'static str>,
    /// Reorgs whose depth is unknown: not measured, or on a cut line.
    pub unknown_depth_reorgs: u64,
    /// Every reorg read, folded.
    #[serde(skip)]
    pub reorg_tally: ReorgTally,
    pub optimistic_events: u64,
    /// Seconds the head was optimistic, from the timestamped changes the run
    /// logged (a head marked optimistic, the status heartbeat's `optimistic`);
    /// `None` when the run says nothing about it.
    pub optimistic_secs: Option<f64>,
    pub missed_duties: u64,
    pub stages: Vec<StageSummary>,
    /// From the run's first event (its startup line, when there is one) to
    /// its first synced gate.
    pub time_to_synced_secs: Option<f64>,
    pub chain: ChainProgress,
    pub imports: u64,
    pub import_ms: LatencyStats,
    pub cl_ms: LatencyStats,
    pub new_payload_ms: LatencyStats,
    pub fcu_ms: LatencyStats,
    pub codes: BTreeMap<String, CodeSummary>,
    pub milestones: Vec<RunMilestone>,
    /// Log files that could not be opened or read to the end: those the
    /// listing found but could not open, and those that failed while read.
    pub unreadable_files: usize,
    /// Log files the directory listing left out for its limit: the oldest.
    pub skipped_files: u64,
    /// Whether the directory listing stopped before its end.
    pub listing_truncated: bool,
    /// Lines longer than the line limit, cut.
    pub truncated_lines: u64,
    /// Lines that are not events.
    pub unparsed_lines: u64,
    /// Cut lines that are no longer events (a cut JSON line): their events,
    /// codes and milestones are lost.
    pub lost_lines: u64,
    /// Events of codes (and uncoded error shapes) first seen once
    /// [`MAX_CODES`] were kept: not compared.
    pub overflowed_codes: u64,
    /// Stages first seen once [`MAX_STAGES`] were kept: not compared.
    pub overflowed_stages: u64,
    /// Milestones past the first [`MAX_RUN_MILESTONES`]: not compared.
    pub overflowed_milestones: u64,
    /// Whether `node_state.json` exists but could not be read (a link, a
    /// FIFO, oversized or not JSON), as opposed to there being none.
    pub node_state_unreadable: bool,
}

impl RunSummary {
    /// Whether the whole run was compared: every file and line read whole,
    /// `node_state.json` read when there is one, every code, stage and
    /// milestone kept. A cut line makes the run incomplete even when it is
    /// still an event: the fields past the cut are gone, and the last one
    /// read may be cut short.
    pub fn is_complete(&self) -> bool {
        !self.events_missing()
            && self.truncated_lines == 0
            && !self.node_state_unreadable
            && self.overflowed_codes == 0
            && self.overflowed_stages == 0
            && self.overflowed_milestones == 0
    }

    /// Whether some of the run's events were never read: files unread, or
    /// lines cut past being events.
    fn events_missing(&self) -> bool {
        self.unreadable_files > 0
            || self.skipped_files > 0
            || self.listing_truncated
            || self.lost_lines > 0
    }

    /// What was left out of the comparison, worded for the reader.
    fn coverage_warnings(&self, run: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.unreadable_files > 0 {
            warnings.push(format!(
                "run {run}: {} log files could not be opened or read to the end",
                self.unreadable_files
            ));
        }
        if self.skipped_files > 0 {
            warnings.push(format!(
                "run {run}: the {} oldest log files over the {MAX_DISCOVERED_LOG_FILES}-file limit were not read",
                self.skipped_files
            ));
        }
        if self.listing_truncated {
            warnings.push(format!(
                "run {run}: only the first {MAX_DIR_ENTRIES_SCANNED} directory entries were listed"
            ));
        }
        if self.lost_lines > 0 {
            warnings.push(format!(
                "run {run}: {} cut lines (over the {MAX_LINE_BYTES}-byte line limit, or a last line with no newline) could not be read as events",
                self.lost_lines
            ));
        }
        let cut_but_read = self.truncated_lines.saturating_sub(self.lost_lines);
        if cut_but_read > 0 {
            warnings.push(format!(
                "run {run}: {cut_but_read} cut lines (over the {MAX_LINE_BYTES}-byte line limit, or a last line with no newline) were read; their fields past the cut may be missing or shortened"
            ));
        }
        if self.node_state_unreadable {
            warnings.push(format!(
                "run {run}: {NODE_STATE_FILE} exists but could not be read (links, FIFOs, oversized and malformed files are refused)"
            ));
        }
        if self.overflowed_codes > 0 {
            warnings.push(format!(
                "run {run}: {} events of codes past the first {MAX_CODES} were not compared",
                self.overflowed_codes
            ));
        }
        if self.overflowed_stages > 0 {
            warnings.push(format!(
                "run {run}: {} sync lines of stages past the first {MAX_STAGES} were not compared",
                self.overflowed_stages
            ));
        }
        if self.overflowed_milestones > 0 {
            warnings.push(format!(
                "run {run}: {} milestones past the first {MAX_RUN_MILESTONES} were not compared",
                self.overflowed_milestones
            ));
        }
        warnings
    }
}

/// A stage still running: where it started.
#[derive(Clone, Debug)]
struct OpenStage {
    index: usize,
    start_ms: Option<i64>,
    start_slot: Option<u64>,
    /// [`RunCollector::head_reports`] when it started: a stage that ends
    /// unfinished got as far as a head reported after this, and no further.
    head_reports: u64,
}

#[derive(Default)]
struct RunCollector {
    summary: RunSummary,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
    start_ms: Option<i64>,
    import: LatencyReservoir,
    cl: LatencyReservoir,
    new_payload: LatencyReservoir,
    fcu: LatencyReservoir,
    peers: LatencyReservoir,
    startup_identity: Option<Identity>,
    fork: Option<String>,
    /// The last canonical head slot reported ([`canonical_head_slot`]): the
    /// run's head, and how far a sync stage got. Never an imported block's
    /// slot: a block may be on a side branch, so a higher one would make a
    /// stage look further along, and faster, than the chain it follows.
    head_slot: Option<u64>,
    /// How many canonical head reports were read.
    head_reports: u64,
    /// When the head became optimistic, while it is.
    optimistic_since: Option<i64>,
    /// Milliseconds the head was optimistic, over the periods that ended.
    optimistic_ms: i64,
    /// Whether any line said whether the head was optimistic.
    optimistic_known: bool,
    checkpoint: Option<OpenStage>,
    sync: Option<OpenStage>,
    sync_episodes: u64,
    milestone_filter: MilestoneFilter,
}

impl RunCollector {
    fn record(&mut self, at: LineRef, event: LogEvent) {
        let summary = &mut self.summary;
        if let Some(millis) = event.timestamp_ms {
            self.first_ms.get_or_insert(millis);
            self.last_ms = Some(self.last_ms.map_or(millis, |last| last.max(millis)));
            if summary.first_ts.is_none() {
                summary.first_ts = event.timestamp.clone();
            }
            summary.last_ts = event.timestamp.clone();
        }
        match event.level {
            LogLevel::Error => summary.errors += 1,
            LogLevel::Warn => summary.warnings += 1,
            _ => {}
        }
        if is_startup_event(&event) {
            self.startup_identity = Some(Identity::from_startup_event(&event));
            if self.start_ms.is_none() {
                self.start_ms = event.timestamp_ms;
            }
        }
        if let Some(fork) = fork_of(&event) {
            self.fork = Some(fork);
        }
        self.record_chain(&at, &event);
        self.record_stages(&at, &event);

        // A line that marks a milestone never adds a code's first sighting
        // too, kept or not: the milestone stands for it.
        let mut milestone_added = false;
        if let Some(mark) = milestone(&event) {
            milestone_added = true;
            if self.milestone_filter.keep(&mark) {
                let key = match fork_of(&event).filter(|_| mark.name == "fork activated") {
                    Some(fork) => format!("{} {fork}", mark.name),
                    None => mark.name,
                };
                self.milestone(key, &event, &at);
            }
        }

        let key = match &event.code {
            Some(code) => Some(code.clone()),
            None if event.level == LogLevel::Error => {
                Some(format!("error: {}", fingerprint(&event.message)))
            }
            None => None,
        };
        if let Some(key) = key {
            let summary = &mut self.summary;
            if let Some(code) = summary.codes.get_mut(&key) {
                code.count += 1;
            } else if summary.codes.len() >= MAX_CODES {
                summary.overflowed_codes += 1;
            } else {
                summary.codes.insert(
                    key.clone(),
                    CodeSummary {
                        level: event.level,
                        count: 1,
                        first_at: at.clone(),
                        first_ts: event.timestamp.clone(),
                        message: clean_text(&event.message, SHOWN_MESSAGE_BYTES),
                    },
                );
                // A code's first sighting is a milestone, unless its line
                // already is one.
                if !milestone_added {
                    let name = format!("first {key}");
                    self.milestone_filter.note(&name);
                    self.milestone(name, &event, &at);
                }
            }
        }
    }

    fn record_chain(&mut self, at: &LineRef, event: &LogEvent) {
        let summary = &mut self.summary;
        let raise = |slot: &mut Option<u64>, value: Option<u64>| {
            if let Some(value) = value {
                *slot = Some(slot.map_or(value, |current| current.max(value)));
            }
        };
        if is_import_event(event) {
            summary.imports += 1;
            for (reservoir, millis) in [
                (&mut self.import, import_millis(event)),
                (&mut self.cl, cl_millis(event)),
                (&mut self.new_payload, event.field_millis("new_payload_ms")),
            ] {
                if let Some(millis) = millis {
                    reservoir.record(millis, at);
                }
            }
        }
        if let Some(millis) = fcu_millis(event) {
            self.fcu.record(millis, at);
        }
        if let Some(slot) = canonical_head_slot(event) {
            self.head_slot = Some(slot);
            self.head_reports += 1;
        }
        let chain = &mut summary.chain;
        raise(&mut chain.finalized_slot, finalized_slot(event));
        raise(
            &mut chain.finalized_epoch,
            whole_line_u64(event, "finalized_epoch"),
        );
        if let Some(lag) = whole_line_u64(event, "head_lag_slots") {
            chain.head_lag_slots = Some(lag);
        }
        if is_status_line(event)
            && let Some(lag) = event.field_u64("finality_lag_epochs")
        {
            chain.finality_lag_epochs = Some(lag);
        }
        if let Some(peers) = whole_line_u64(event, "peers") {
            self.peers.record(peers as f64, at);
        }
        let optimistic = if is_optimistic_event(event) {
            summary.optimistic_events += 1;
            Some(true)
        } else {
            optimistic_state(event)
        };
        if let Some(depth) = reorg_depth(event) {
            summary.reorg_tally.record(depth);
            summary.reorgs = summary.reorg_tally.count;
            (summary.max_reorg_depth, summary.max_reorg_depth_kind) =
                summary.reorg_tally.deepest_parts();
            summary.unknown_depth_reorgs = summary.reorg_tally.unknown;
        }
        if is_missed_duty(event) {
            summary.missed_duties += 1;
        }
        if let Some(optimistic) = optimistic {
            self.optimistic_change(optimistic, event.timestamp_ms);
        }
    }

    /// The head is (or is no longer) optimistic as of `at`: a period that
    /// ends adds its time, one that starts is remembered. A line without a
    /// timestamp says the state, not when.
    fn optimistic_change(&mut self, optimistic: bool, at: Option<i64>) {
        self.optimistic_known = true;
        match (optimistic, self.optimistic_since) {
            (true, None) => self.optimistic_since = at,
            (false, Some(since)) => {
                if let Some(at) = at {
                    self.optimistic_ms = self.optimistic_ms.saturating_add((at - since).max(0));
                }
                self.optimistic_since = None;
            }
            _ => {}
        }
    }

    fn record_stages(&mut self, at: &LineRef, event: &LogEvent) {
        if is_checkpoint_start(event) && self.checkpoint.is_none() {
            self.checkpoint =
                self.stage_entry("checkpoint".to_string(), at)
                    .map(|index| OpenStage {
                        index,
                        start_ms: event.timestamp_ms,
                        start_slot: None,
                        head_reports: self.head_reports,
                    });
        }
        if is_checkpoint_done(event) {
            let open = match self.checkpoint.take() {
                Some(open) => Some(open),
                // A completion without its start (logged before the files
                // read) still counts, without a duration.
                None => self
                    .stage_entry("checkpoint".to_string(), at)
                    .map(|index| OpenStage {
                        index,
                        start_ms: None,
                        start_slot: None,
                        head_reports: self.head_reports,
                    }),
            };
            if let Some(open) = open {
                let slot = event.field_u64("slot");
                self.close_stage(&open, event.timestamp_ms, slot, at, true);
            }
        }
        match sync_gate(event) {
            Some(true) if self.sync.is_none() => {
                self.sync_episodes += 1;
                let start_slot = event.field_u64("head_slot").or(self.head_slot);
                self.sync = self
                    .stage_entry(format!("sync {}", self.sync_episodes), at)
                    .map(|index| OpenStage {
                        index,
                        start_ms: event.timestamp_ms,
                        start_slot,
                        head_reports: self.head_reports,
                    });
            }
            Some(false) => {
                if self.summary.time_to_synced_secs.is_none()
                    && let (Some(from), Some(to)) =
                        (self.start_ms.or(self.first_ms), event.timestamp_ms)
                {
                    self.summary.time_to_synced_secs = Some((to - from).max(0) as f64 / 1_000.0);
                }
                if let Some(open) = self.sync.take() {
                    let end_slot = event.field_u64("head_slot").or(self.head_slot);
                    self.close_stage(&open, event.timestamp_ms, end_slot, at, true);
                }
            }
            _ => {}
        }
    }

    /// Fills the stage at `open.index` with its duration and slots, ending at
    /// `end_ms` and `end_slot`.
    fn close_stage(
        &mut self,
        open: &OpenStage,
        end_ms: Option<i64>,
        end_slot: Option<u64>,
        at: &LineRef,
        completed: bool,
    ) {
        let Some(stage) = self.summary.stages.get_mut(open.index) else {
            return;
        };
        stage.completed = completed;
        stage.elapsed_secs = open
            .start_ms
            .zip(end_ms)
            .map(|(start, end)| (end - start).max(0) as f64 / 1_000.0);
        stage.slots = open
            .start_slot
            .zip(end_slot)
            .map(|(start, end)| end.saturating_sub(start));
        stage.slots_per_sec = match (stage.slots, stage.elapsed_secs) {
            (Some(slots), Some(secs)) if secs > 0.0 => Some(round2(slots as f64 / secs)),
            _ => None,
        };
        stage.at = at.clone();
    }

    /// A new stage's index; `None` once [`MAX_STAGES`] are kept.
    fn stage_entry(&mut self, stage: String, at: &LineRef) -> Option<usize> {
        let stages = &mut self.summary.stages;
        if stages.len() >= MAX_STAGES {
            self.summary.overflowed_stages += 1;
            return None;
        }
        stages.push(StageSummary {
            stage,
            at: at.clone(),
            ..StageSummary::default()
        });
        Some(stages.len() - 1)
    }

    fn milestone(&mut self, key: String, event: &LogEvent, at: &LineRef) {
        let milestones = &mut self.summary.milestones;
        if milestones.len() < MAX_RUN_MILESTONES {
            milestones.push(RunMilestone {
                key,
                ts: event.timestamp.clone(),
                at: at.clone(),
            });
        } else {
            self.summary.overflowed_milestones += 1;
        }
    }

    fn finish(mut self, identity_from_state: Option<Identity>) -> RunSummary {
        // A stage still running ends, incomplete, at the last event read.
        for open in [self.checkpoint.take(), self.sync.take()]
            .into_iter()
            .flatten()
        {
            let at = self
                .summary
                .stages
                .get(open.index)
                .map(|stage| stage.at.clone())
                .unwrap_or_default();
            // Its slots run to the last canonical head reported since it
            // started, never to a higher imported block; with no head
            // reported since (older files hold no heartbeat of a syncing
            // node), how far it got is unknown, not zero.
            let reached = self
                .head_slot
                .filter(|_| self.head_reports > open.head_reports);
            let last_ms = self.last_ms;
            self.close_stage(&open, last_ms, reached, &at, false);
        }
        // A head still optimistic stays so to the last event read.
        if let (Some(since), Some(last)) = (self.optimistic_since.take(), self.last_ms) {
            self.optimistic_ms = self.optimistic_ms.saturating_add((last - since).max(0));
        }
        self.summary.optimistic_secs = self
            .optimistic_known
            .then(|| round2(self.optimistic_ms as f64 / 1_000.0));
        let mut startup = self.startup_identity.take().unwrap_or_default();
        if let Some(fork) = self.fork.take() {
            startup.fork = Some(fork);
        }
        let summary = &mut self.summary;
        summary.identity = match identity_from_state.filter(|identity| !identity.is_empty()) {
            Some(state) => state.or(&startup),
            None => startup,
        };
        summary.duration_secs = match (self.first_ms, self.last_ms) {
            (Some(first), Some(last)) => Some((last - first) as f64 / 1_000.0),
            _ => None,
        };
        summary.import_ms = self.import.stats();
        summary.cl_ms = self.cl.stats();
        summary.new_payload_ms = self.new_payload.stats();
        summary.fcu_ms = self.fcu.stats();
        let chain = &mut summary.chain;
        chain.head_slot = self.head_slot;
        let peers = self.peers.stats();
        chain.peers_min = self.peers.min();
        chain.peers_median = peers.p50_ms;
        chain.peers_last = self.peers.last;
        self.summary
    }
}

/// Whether `event` is the node's status line (the heartbeat or the one
/// `SIGUSR1` asks for), whole: what the vitals see of the canonical chain.
fn is_status_line(event: &LogEvent) -> bool {
    !event.truncated
        && matches!(
            event.message.as_str(),
            "Node status" | "Status snapshot (on demand)"
        )
}

/// Whether the head is optimistic, as the node reports it: the line it logs
/// the moment that changes (`Head optimism changed`, whatever the sync gate
/// says) or the status heartbeat (its `optimistic` field); `None` for any
/// other line, or a cut one.
fn optimistic_state(event: &LogEvent) -> Option<bool> {
    if event.truncated
        || !matches!(
            event.message.as_str(),
            "Head optimism changed" | "Node status" | "Status snapshot (on demand)"
        )
    {
        return None;
    }
    match event.field_text("optimistic")?.as_ref() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Reads `source` into its [`RunSummary`].
pub fn summarize_run(source: &LogSource) -> Result<RunSummary, PathError> {
    let opened = source.open()?;
    let mut collector = RunCollector::default();
    let stats = scan_events(&opened.files, |at, event| {
        collector.record(at, event);
        true
    });
    collector.summary.files = stats.files;
    collector.summary.lines = stats.lines;
    collector.summary.events = stats.events;
    collector.summary.unreadable_files = stats
        .unreadable_files
        .saturating_add(usize::try_from(opened.unreadable_files).unwrap_or(usize::MAX));
    collector.summary.truncated_lines = stats.truncated_lines;
    collector.summary.unparsed_lines = stats.unparsed_lines;
    collector.summary.lost_lines = stats.lost_lines;
    collector.summary.skipped_files = opened.skipped_files;
    collector.summary.listing_truncated = opened.listing_truncated;
    let state = match &opened.dir {
        Some(dir) => dir.read_node_state().unwrap_or_else(|_| {
            collector.summary.node_state_unreadable = true;
            None
        }),
        None => None,
    };
    let identity = state.map(|state| Identity::from_node_state(&state));
    Ok(collector.finish(identity))
}

/// A run as the diff shows it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RunBrief {
    pub files: usize,
    pub lines: u64,
    pub events: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_ts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    pub errors: u64,
    pub warnings: u64,
    pub reorgs: u64,
    /// The deepest reorg as far as the run proves it
    /// ([`ReorgTally::deepest`]): the depth, when one was measured, and its
    /// kind (`exact`, `lower_bound`, `unknown`); both absent when the run
    /// had none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_reorg_depth: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_reorg_depth_kind: Option<&'static str>,
    /// Reorgs whose depth is unknown: not measured, or on a cut line.
    #[serde(skip_serializing_if = "is_zero")]
    pub unknown_depth_reorgs: u64,
    /// Every reorg read, folded: what the text layouts word the deepest
    /// from ([`reorg_depth_text`]).
    #[serde(skip)]
    pub reorg_tally: ReorgTally,
    pub optimistic_events: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimistic_secs: Option<f64>,
    pub missed_duties: u64,
    /// Files that could not be opened or read to the end.
    pub unreadable_files: usize,
    /// Files the directory listing left out for its limit: the oldest.
    pub skipped_files: u64,
    /// Whether the directory listing stopped before its end.
    pub listing_truncated: bool,
    /// Lines longer than the line limit: cut, their fields past the cut
    /// missing.
    pub truncated_lines: u64,
    /// Cut lines that are no longer events: lost.
    pub lost_lines: u64,
    /// Lines that are not events (banners, blank lines, cut JSON).
    #[serde(skip_serializing_if = "is_zero")]
    pub unparsed_lines: u64,
    /// Events of codes past the kept limit: not compared.
    pub overflowed_codes: u64,
    /// Sync lines of stages past the kept limit: not compared.
    pub overflowed_stages: u64,
    /// Milestones past the kept limit: not compared.
    pub overflowed_milestones: u64,
    /// Whether `node_state.json` exists but could not be read.
    pub node_state_unreadable: bool,
}

impl RunBrief {
    fn of(run: &RunSummary) -> Self {
        Self {
            files: run.files,
            lines: run.lines,
            events: run.events,
            first_ts: run.first_ts.clone(),
            last_ts: run.last_ts.clone(),
            duration_secs: run.duration_secs,
            errors: run.errors,
            warnings: run.warnings,
            reorgs: run.reorgs,
            max_reorg_depth: run.max_reorg_depth,
            max_reorg_depth_kind: run.max_reorg_depth_kind,
            unknown_depth_reorgs: run.unknown_depth_reorgs,
            reorg_tally: run.reorg_tally,
            optimistic_events: run.optimistic_events,
            optimistic_secs: run.optimistic_secs,
            missed_duties: run.missed_duties,
            unreadable_files: run.unreadable_files,
            skipped_files: run.skipped_files,
            listing_truncated: run.listing_truncated,
            truncated_lines: run.truncated_lines,
            lost_lines: run.lost_lines,
            unparsed_lines: run.unparsed_lines,
            overflowed_codes: run.overflowed_codes,
            overflowed_stages: run.overflowed_stages,
            overflowed_milestones: run.overflowed_milestones,
            node_state_unreadable: run.node_state_unreadable,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldChange {
    pub field: &'static str,
    pub a: Option<String>,
    pub b: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Both,
    AOnly,
    BOnly,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StageDelta {
    pub stage: String,
    pub presence: Presence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_slots_per_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_slots_per_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_delta_pct: Option<f64>,
    /// Whether both runs finished the stage.
    pub completed_in_both: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_at: Option<LineRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_at: Option<LineRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetricDelta {
    pub metric: &'static str,
    pub a: Option<f64>,
    pub b: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_pct: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CodeDelta {
    pub code: String,
    pub level: LogLevel,
    pub a_count: u64,
    pub b_count: u64,
    pub delta: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_at: Option<LineRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_at: Option<LineRef>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DivergencePoint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<LineRef>,
}

impl DivergencePoint {
    fn of(milestone: Option<&RunMilestone>) -> Self {
        Self {
            key: milestone.map(|milestone| milestone.key.clone()),
            ts: milestone.and_then(|milestone| milestone.ts.clone()),
            at: milestone.map(|milestone| milestone.at.clone()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Divergence {
    /// Position in the milestone sequences, from 0.
    pub index: usize,
    /// `milestones` when the sequences part; `new_code` when they match but
    /// B logs a code A never did.
    pub reason: &'static str,
    pub a: DivergencePoint,
    pub b: DivergencePoint,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DiffOmitted {
    pub sync_stage_deltas: u64,
    pub chain_deltas: u64,
    pub perf_deltas: u64,
    pub codes_new_in_b: u64,
    pub codes_resolved_in_b: u64,
    pub codes_changed: u64,
    pub identity_changes: u64,
    /// The first divergence, found but dropped to fit the budget.
    pub first_divergence: u64,
}

impl DiffOmitted {
    fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

/// The comparison of run A (the baseline) with run B.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LogDiff {
    pub kind: &'static str,
    pub schema_version: u32,
    pub untrusted_data_policy: &'static str,
    pub budget_tokens: usize,
    pub estimated_tokens: usize,
    pub truncated: bool,
    /// Whether both runs were compared whole: every file read, every code,
    /// stage and milestone kept. When not, `coverage_warnings` says what was
    /// left out.
    pub coverage_complete: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_warnings: Vec<String>,
    /// A run's input was not read whole (a log file unreadable or skipped,
    /// the listing cut, a line lost) or its milestones or codes overflowed,
    /// so its milestones may miss some: a divergence found may come from the
    /// missing events, and an earlier one, or one at all, may be hidden.
    /// Always written, so a reader never takes its absence for `false`.
    pub divergence_inconclusive: bool,
    /// A run's codes were not all compared, so the new, gone and changed
    /// code lists may be missing codes or name some wrongly.
    #[serde(skip_serializing_if = "is_false")]
    pub codes_incomplete: bool,
    pub run_a: RunBrief,
    pub run_b: RunBrief,
    /// Identity fields both runs share.
    pub identity_shared: Identity,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub identity_changes: Vec<FieldChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_divergence: Option<Divergence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes_new_in_b: Vec<CodeDelta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sync_stage_deltas: Vec<StageDelta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_to_synced: Option<MetricDelta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chain_deltas: Vec<MetricDelta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub perf_deltas: Vec<MetricDelta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes_resolved_in_b: Vec<CodeDelta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes_changed: Vec<CodeDelta>,
    #[serde(skip_serializing_if = "DiffOmitted::is_zero")]
    pub omitted: DiffOmitted,
}

fn pct(a: f64, b: f64) -> Option<f64> {
    (a != 0.0).then(|| round2((b - a) / a * 100.0))
}

fn metric(metric: &'static str, a: Option<f64>, b: Option<f64>) -> MetricDelta {
    let (delta, delta_pct) = match (a, b) {
        (Some(a), Some(b)) => (Some(round2(b - a)), pct(a, b)),
        _ => (None, None),
    };
    MetricDelta {
        metric,
        a,
        b,
        delta,
        delta_pct,
    }
}

/// Whether a delta has anything to say: a value on either side.
fn has_value(delta: &MetricDelta) -> bool {
    delta.a.is_some() || delta.b.is_some()
}

fn count(value: u64) -> Option<f64> {
    Some(value as f64)
}

fn slot(value: Option<u64>) -> Option<f64> {
    value.map(|value| value as f64)
}

/// Compares two summaries.
pub fn compare_runs(a: &RunSummary, b: &RunSummary, budget_tokens: usize) -> LogDiff {
    let mut shared = Identity::default();
    let mut identity_changes = Vec::new();
    for key in COMPARED_IDENTITY {
        let (left, right) = (a.identity.get(key), b.identity.get(key));
        if left == right {
            if let (Some(value), Some(slot)) = (left, shared.slot(key)) {
                *slot = Some(value.to_string());
            }
        } else {
            identity_changes.push(FieldChange {
                field: key,
                a: left.map(str::to_string),
                b: right.map(str::to_string),
            });
        }
    }

    let mut sync_stage_deltas = Vec::new();
    for stage in &a.stages {
        let other = b.stages.iter().find(|other| other.stage == stage.stage);
        sync_stage_deltas.push(stage_delta(Some(stage), other));
    }
    for stage in &b.stages {
        if !a.stages.iter().any(|other| other.stage == stage.stage) {
            sync_stage_deltas.push(stage_delta(None, Some(stage)));
        }
    }
    // The biggest changes first; a stage only one run has counts as one.
    let weight = |delta: &StageDelta| match delta.presence {
        Presence::Both => delta.delta_pct.map_or(0.0, f64::abs),
        Presence::AOnly | Presence::BOnly => f64::INFINITY,
    };
    sync_stage_deltas.sort_by(|left, right| weight(right).total_cmp(&weight(left)));

    let time_to_synced = Some(metric(
        "time_to_synced_secs",
        a.time_to_synced_secs,
        b.time_to_synced_secs,
    ))
    .filter(has_value);
    let (ca, cb) = (&a.chain, &b.chain);
    let chain_deltas: Vec<MetricDelta> = [
        metric("head_slot", slot(ca.head_slot), slot(cb.head_slot)),
        metric(
            "finalized_slot",
            slot(ca.finalized_slot),
            slot(cb.finalized_slot),
        ),
        metric(
            "finalized_epoch",
            slot(ca.finalized_epoch),
            slot(cb.finalized_epoch),
        ),
        metric(
            "head_lag_slots",
            slot(ca.head_lag_slots),
            slot(cb.head_lag_slots),
        ),
        metric(
            "finality_lag_epochs",
            slot(ca.finality_lag_epochs),
            slot(cb.finality_lag_epochs),
        ),
        metric("peers_min", ca.peers_min, cb.peers_min),
        metric("peers_median", ca.peers_median, cb.peers_median),
        metric("peers_last", ca.peers_last, cb.peers_last),
        metric("reorgs", count(a.reorgs), count(b.reorgs)),
        metric(
            "optimistic_events",
            count(a.optimistic_events),
            count(b.optimistic_events),
        ),
        metric("optimistic_secs", a.optimistic_secs, b.optimistic_secs),
        metric(
            "missed_duties",
            count(a.missed_duties),
            count(b.missed_duties),
        ),
        metric("errors", count(a.errors), count(b.errors)),
        metric("warnings", count(a.warnings), count(b.warnings)),
    ]
    .into_iter()
    .filter(has_value)
    .collect();
    let perf_deltas: Vec<MetricDelta> = [
        metric("imports", count(a.imports), count(b.imports)),
        metric("import_p50_ms", a.import_ms.p50_ms, b.import_ms.p50_ms),
        metric("import_p95_ms", a.import_ms.p95_ms, b.import_ms.p95_ms),
        metric("import_p99_ms", a.import_ms.p99_ms, b.import_ms.p99_ms),
        metric("cl_p50_ms", a.cl_ms.p50_ms, b.cl_ms.p50_ms),
        metric("cl_p95_ms", a.cl_ms.p95_ms, b.cl_ms.p95_ms),
        metric("cl_p99_ms", a.cl_ms.p99_ms, b.cl_ms.p99_ms),
        metric(
            "new_payload_p50_ms",
            a.new_payload_ms.p50_ms,
            b.new_payload_ms.p50_ms,
        ),
        metric(
            "new_payload_p95_ms",
            a.new_payload_ms.p95_ms,
            b.new_payload_ms.p95_ms,
        ),
        metric(
            "new_payload_p99_ms",
            a.new_payload_ms.p99_ms,
            b.new_payload_ms.p99_ms,
        ),
        metric("fcu_p50_ms", a.fcu_ms.p50_ms, b.fcu_ms.p50_ms),
        metric("fcu_p95_ms", a.fcu_ms.p95_ms, b.fcu_ms.p95_ms),
        metric("fcu_p99_ms", a.fcu_ms.p99_ms, b.fcu_ms.p99_ms),
    ]
    .into_iter()
    .filter(has_value)
    .collect();

    let mut codes_new_in_b = Vec::new();
    let mut codes_resolved_in_b = Vec::new();
    let mut codes_changed = Vec::new();
    for (code, left) in &a.codes {
        match b.codes.get(code) {
            None => codes_resolved_in_b.push(code_delta(code, Some(left), None)),
            Some(right) if right.count != left.count => {
                codes_changed.push(code_delta(code, Some(left), Some(right)))
            }
            Some(_) => {}
        }
    }
    for (code, right) in &b.codes {
        if !a.codes.contains_key(code) {
            codes_new_in_b.push(code_delta(code, None, Some(right)));
        }
    }
    codes_new_in_b.sort_by(|x, y| y.b_count.cmp(&x.b_count).then_with(|| x.code.cmp(&y.code)));
    codes_resolved_in_b.sort_by(|x, y| y.a_count.cmp(&x.a_count).then_with(|| x.code.cmp(&y.code)));
    codes_changed.sort_by(|x, y| {
        y.delta
            .unsigned_abs()
            .cmp(&x.delta.unsigned_abs())
            .then_with(|| x.code.cmp(&y.code))
    });

    let mut coverage_warnings = a.coverage_warnings("A");
    coverage_warnings.extend(b.coverage_warnings("B"));
    let first_divergence = first_divergence(a, b);
    let coverage_complete = a.is_complete() && b.is_complete();
    // Whether or not the milestones part, anything not read whole may have
    // moved the point or hidden it.
    let divergence_inconclusive = !coverage_complete;
    let codes_incomplete = a.overflowed_codes > 0
        || b.overflowed_codes > 0
        || a.events_missing()
        || b.events_missing();

    LogDiff {
        kind: DIFF_KIND,
        schema_version: 1,
        untrusted_data_policy: UNTRUSTED_DATA_POLICY,
        budget_tokens: clamp_budget(budget_tokens),
        estimated_tokens: 0,
        truncated: false,
        coverage_complete,
        coverage_warnings,
        divergence_inconclusive,
        codes_incomplete,
        run_a: RunBrief::of(a),
        run_b: RunBrief::of(b),
        identity_shared: shared,
        identity_changes,
        first_divergence,
        codes_new_in_b,
        sync_stage_deltas,
        time_to_synced,
        chain_deltas,
        perf_deltas,
        codes_resolved_in_b,
        codes_changed,
        omitted: DiffOmitted::default(),
    }
}

fn stage_delta(a: Option<&StageSummary>, b: Option<&StageSummary>) -> StageDelta {
    let stage = a.or(b).map(|stage| stage.stage.clone()).unwrap_or_default();
    let a_secs = a.and_then(|stage| stage.elapsed_secs);
    let b_secs = b.and_then(|stage| stage.elapsed_secs);
    let a_rate = a.and_then(|stage| stage.slots_per_sec);
    let b_rate = b.and_then(|stage| stage.slots_per_sec);
    StageDelta {
        stage,
        presence: match (a, b) {
            (Some(_), Some(_)) => Presence::Both,
            (Some(_), None) => Presence::AOnly,
            _ => Presence::BOnly,
        },
        a_secs,
        b_secs,
        delta_secs: a_secs.zip(b_secs).map(|(a, b)| round2(b - a)),
        delta_pct: a_secs.zip(b_secs).and_then(|(a, b)| pct(a, b)),
        a_slots_per_sec: a_rate,
        b_slots_per_sec: b_rate,
        rate_delta_pct: a_rate.zip(b_rate).and_then(|(a, b)| pct(a, b)),
        completed_in_both: a.is_some_and(|stage| stage.completed)
            && b.is_some_and(|stage| stage.completed),
        a_at: a.map(|stage| stage.at.clone()),
        b_at: b.map(|stage| stage.at.clone()),
    }
}

fn code_delta(code: &str, a: Option<&CodeSummary>, b: Option<&CodeSummary>) -> CodeDelta {
    let level = b.or(a).map(|summary| summary.level).unwrap_or_default();
    let message = b
        .or(a)
        .map(|summary| summary.message.clone())
        .unwrap_or_default();
    let a_count = a.map_or(0, |summary| summary.count);
    let b_count = b.map_or(0, |summary| summary.count);
    CodeDelta {
        code: code.to_string(),
        level,
        a_count,
        b_count,
        delta: i64::try_from(b_count).unwrap_or(i64::MAX)
            - i64::try_from(a_count).unwrap_or(i64::MAX),
        a_at: a.map(|summary| summary.first_at.clone()),
        b_at: b.map(|summary| summary.first_at.clone()),
        message,
    }
}

/// The first index where B's milestones part from A's; when they never do,
/// the first code B logs that A never did.
fn first_divergence(a: &RunSummary, b: &RunSummary) -> Option<Divergence> {
    let longest = a.milestones.len().max(b.milestones.len());
    for index in 0..longest {
        let (left, right) = (a.milestones.get(index), b.milestones.get(index));
        if left.map(|milestone| &milestone.key) != right.map(|milestone| &milestone.key) {
            return Some(Divergence {
                index,
                reason: "milestones",
                a: DivergencePoint::of(left),
                b: DivergencePoint::of(right),
            });
        }
    }
    let (code, summary) = b
        .codes
        .iter()
        .filter(|(code, _)| !a.codes.contains_key(*code))
        .min_by_key(|(_, summary)| {
            (
                summary
                    .first_ts
                    .as_deref()
                    .and_then(parse_rfc3339_millis)
                    .unwrap_or(i64::MAX),
                summary.first_at.clone(),
            )
        })?;
    Some(Divergence {
        index: longest,
        reason: "new_code",
        a: DivergencePoint::of(None),
        b: DivergencePoint {
            key: Some(format!("first {code}")),
            ts: summary.first_ts.clone(),
            at: Some(summary.first_at.clone()),
        },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiffSection {
    CodesChanged,
    StageDeltas,
    CodesResolved,
    ChainDeltas,
    PerfDeltas,
    CodesNew,
    IdentityChanges,
}

const DIFF_SHED_ORDER: [DiffSection; 7] = [
    DiffSection::CodesChanged,
    DiffSection::StageDeltas,
    DiffSection::CodesResolved,
    DiffSection::ChainDeltas,
    DiffSection::PerfDeltas,
    DiffSection::CodesNew,
    DiffSection::IdentityChanges,
];

impl LogDiff {
    fn section_len(&self, section: DiffSection) -> usize {
        match section {
            DiffSection::CodesChanged => self.codes_changed.len(),
            DiffSection::StageDeltas => self.sync_stage_deltas.len(),
            DiffSection::CodesResolved => self.codes_resolved_in_b.len(),
            DiffSection::ChainDeltas => self.chain_deltas.len(),
            DiffSection::PerfDeltas => self.perf_deltas.len(),
            DiffSection::CodesNew => self.codes_new_in_b.len(),
            DiffSection::IdentityChanges => self.identity_changes.len(),
        }
    }

    /// Drops the last `count` items of `section`: lists are sorted most
    /// important first.
    fn shed(&mut self, section: DiffSection, count: usize) {
        let take = count.min(self.section_len(section));
        let dropped = take as u64;
        match section {
            DiffSection::CodesChanged => {
                self.codes_changed.truncate(self.codes_changed.len() - take);
                self.omitted.codes_changed += dropped;
            }
            DiffSection::StageDeltas => {
                self.sync_stage_deltas
                    .truncate(self.sync_stage_deltas.len() - take);
                self.omitted.sync_stage_deltas += dropped;
            }
            DiffSection::CodesResolved => {
                self.codes_resolved_in_b
                    .truncate(self.codes_resolved_in_b.len() - take);
                self.omitted.codes_resolved_in_b += dropped;
            }
            DiffSection::ChainDeltas => {
                self.chain_deltas.truncate(self.chain_deltas.len() - take);
                self.omitted.chain_deltas += dropped;
            }
            DiffSection::PerfDeltas => {
                self.perf_deltas.truncate(self.perf_deltas.len() - take);
                self.omitted.perf_deltas += dropped;
            }
            DiffSection::CodesNew => {
                self.codes_new_in_b
                    .truncate(self.codes_new_in_b.len() - take);
                self.omitted.codes_new_in_b += dropped;
            }
            DiffSection::IdentityChanges => {
                self.identity_changes
                    .truncate(self.identity_changes.len() - take);
                self.omitted.identity_changes += dropped;
            }
        }
    }

    fn shorten(&mut self) {
        for delta in self
            .codes_new_in_b
            .iter_mut()
            .chain(self.codes_resolved_in_b.iter_mut())
            .chain(self.codes_changed.iter_mut())
        {
            delta.message = clean_text(&delta.message, SHORT_MESSAGE_BYTES);
        }
        self.identity_shared = Identity::default();
    }
}

/// Renders `diff` in `format` within its budget, shedding as needed.
pub fn fit_diff_to_budget(mut diff: LogDiff, format: DiffFormat) -> String {
    let budget = clamp_budget(diff.budget_tokens);
    diff.budget_tokens = budget;
    let mut step = 0usize;
    loop {
        let rendered = render_estimated(&mut diff, format);
        let tokens = estimate_tokens(&rendered);
        if tokens <= budget {
            return rendered;
        }
        diff.truncated = true;
        let far = tokens > budget.saturating_mul(2);
        if let Some(section) = DIFF_SHED_ORDER
            .iter()
            .copied()
            .find(|section| diff.section_len(*section) > 0)
        {
            let len = diff.section_len(section);
            diff.shed(section, if far { len.div_ceil(2) } else { 1 });
            continue;
        }
        match step {
            0 => diff.shorten(),
            1 => diff.time_to_synced = None,
            2 => {
                for run in [&mut diff.run_a, &mut diff.run_b] {
                    run.first_ts = None;
                    run.last_ts = None;
                    run.duration_secs = None;
                }
            }
            3 => diff.coverage_warnings.truncate(1),
            4 => {
                if diff.first_divergence.take().is_some() {
                    diff.omitted.first_divergence += 1;
                }
            }
            5 => diff.coverage_warnings.clear(),
            _ => return render_minimal(&diff, format),
        }
        step += 1;
    }
}

/// The smallest answer, for a budget even the barest diff exceeds: the
/// notice, whether items were shed, whether coverage was complete and
/// whether the divergence is inconclusive. It always fits
/// [`crate::digest::MIN_BUDGET_TOKENS`] (a test pins it).
///
/// It writes the constants, not the diff's public fields, so a caller that
/// changed `kind` or `untrusted_data_policy` cannot push it past that bound.
fn render_minimal(diff: &LogDiff, format: DiffFormat) -> String {
    let (complete, inconclusive) = (diff.coverage_complete, diff.divergence_inconclusive);
    with_final_newline(match format {
        DiffFormat::Json => serde_json::json!({
            "kind": DIFF_KIND,
            "truncated": true,
            "coverage_complete": complete,
            "divergence_inconclusive": inconclusive,
            "untrusted_data_policy": UNTRUSTED_DATA_POLICY,
        })
        .to_string(),
        DiffFormat::Markdown => format!(
            "# ethlambda log diff\n> {UNTRUSTED_DATA_POLICY}\ntruncated=true coverage_complete={complete} divergence_inconclusive={inconclusive}; raise --budget\n"
        ),
        DiffFormat::Columnar => format!(
            "# {DIFF_KIND}\ttruncated=true\tcoverage_complete={complete}\tdivergence_inconclusive={inconclusive}\n# untrusted_data_policy\t{UNTRUSTED_DATA_POLICY}\n"
        ),
    })
}

fn coverage_word(complete: bool) -> &'static str {
    if complete { "complete" } else { "incomplete" }
}

fn render_estimated(diff: &mut LogDiff, format: DiffFormat) -> String {
    let mut rendered = render(diff, format);
    for _ in 0..4 {
        let tokens = estimate_tokens(&rendered);
        if tokens == diff.estimated_tokens {
            break;
        }
        diff.estimated_tokens = tokens;
        rendered = render(diff, format);
    }
    rendered
}

/// Summarizes both runs and renders their diff within the budget.
pub fn render_diff(options: &DiffOptions) -> Result<String, PathError> {
    let a = summarize_run(&options.run_a)?;
    let b = summarize_run(&options.run_b)?;
    Ok(fit_diff_to_budget(
        compare_runs(&a, &b, options.budget_tokens),
        options.format,
    ))
}

fn render(diff: &LogDiff, format: DiffFormat) -> String {
    with_final_newline(match format {
        DiffFormat::Json => serde_json::to_string(diff).unwrap_or_default(),
        DiffFormat::Markdown => render_markdown(diff),
        DiffFormat::Columnar => render_columnar(diff),
    })
}

fn show<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

fn render_markdown(diff: &LogDiff) -> String {
    let mut out = String::new();
    out.push_str("# ethlambda log diff (A = baseline, B = candidate)\n");
    let _ = writeln!(out, "> {}", diff.untrusted_data_policy);
    let _ = writeln!(
        out,
        "budget {} tokens, estimated {}, truncated {}, coverage {}, coverage_complete={}, divergence_inconclusive={}",
        diff.budget_tokens,
        diff.estimated_tokens,
        diff.truncated,
        coverage_word(diff.coverage_complete),
        diff.coverage_complete,
        diff.divergence_inconclusive
    );
    if !diff.coverage_warnings.is_empty() {
        out.push_str("\n## Coverage (incomplete)\n");
        for warning in &diff.coverage_warnings {
            let _ = writeln!(out, "- {warning}");
        }
    }
    out.push_str("\n## Runs\n");
    for (name, run) in [("A", &diff.run_a), ("B", &diff.run_b)] {
        let _ = writeln!(
            out,
            "- {name}: {} files ({} unreadable, {} skipped), {} lines ({} unparsed, {} cut, {} lost), {} events, {} errors, {} warnings, {} reorgs (max depth {}), {} optimistic ({} s), {} missed duties, {} .. {} ({} s)",
            run.files,
            run.unreadable_files,
            run.skipped_files,
            run.lines,
            run.unparsed_lines,
            run.truncated_lines,
            run.lost_lines,
            run.events,
            run.errors,
            run.warnings,
            run.reorgs,
            reorg_depth_text(&run.reorg_tally),
            run.optimistic_events,
            show(run.optimistic_secs),
            run.missed_duties,
            show(run.first_ts.as_deref()),
            show(run.last_ts.as_deref()),
            show(run.duration_secs)
        );
    }
    let shared = diff.identity_shared.entries();
    if !shared.is_empty() || !diff.identity_changes.is_empty() {
        out.push_str("\n## Identity\n");
        if !shared.is_empty() {
            let pairs: Vec<String> = shared
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            let _ = writeln!(out, "- same: {}", pairs.join(" "));
        }
        for change in &diff.identity_changes {
            let _ = writeln!(
                out,
                "- {}: {} -> {}",
                change.field,
                show(change.a.as_deref()),
                show(change.b.as_deref())
            );
        }
    }
    let inconclusive = if diff.divergence_inconclusive {
        " (inconclusive)"
    } else {
        ""
    };
    if let Some(divergence) = &diff.first_divergence {
        let _ = writeln!(
            out,
            "\n## First divergence (#{}, {}){inconclusive}\n- A: {} {} {}\n- B: {} {} {}",
            divergence.index,
            divergence.reason,
            show(divergence.a.key.as_deref()),
            show(divergence.a.ts.as_deref()),
            show(divergence.a.at.as_ref()),
            show(divergence.b.key.as_deref()),
            show(divergence.b.ts.as_deref()),
            show(divergence.b.at.as_ref())
        );
        if diff.divergence_inconclusive {
            out.push_str(
                "- inconclusive: input coverage was incomplete (see Coverage), so this divergence may come from missing events, and an earlier one may be hidden\n",
            );
        }
    } else if diff.omitted.first_divergence > 0 {
        let _ = writeln!(
            out,
            "\n## First divergence{inconclusive}\n- found, but dropped to fit the budget; raise it to see it"
        );
    } else if diff.divergence_inconclusive {
        let _ = writeln!(
            out,
            "\n## First divergence{inconclusive}\n- none in the part compared; inconclusive: input coverage was incomplete (see Coverage), so a divergence may lie in the events not compared"
        );
    }
    let codes_note = if diff.codes_incomplete {
        " (may be incomplete: not every code was compared)"
    } else {
        ""
    };
    let codes = |out: &mut String, title: &str, deltas: &[CodeDelta]| {
        if deltas.is_empty() {
            return;
        }
        let _ = writeln!(out, "\n## {title}{codes_note}");
        for delta in deltas {
            let _ = writeln!(
                out,
                "- {} {}: {} -> {} ({:+}) A {} B {}: {}",
                delta.code,
                delta.level,
                delta.a_count,
                delta.b_count,
                delta.delta,
                show(delta.a_at.as_ref()),
                show(delta.b_at.as_ref()),
                delta.message
            );
        }
    };
    codes(&mut out, "Codes new in B", &diff.codes_new_in_b);
    if !diff.sync_stage_deltas.is_empty() || diff.time_to_synced.is_some() {
        out.push_str("\n## Sync stages\n");
        if let Some(total) = &diff.time_to_synced {
            let _ = writeln!(
                out,
                "- time to synced: {} s -> {} s ({}%)",
                show(total.a),
                show(total.b),
                show(total.delta_pct)
            );
        }
        for delta in &diff.sync_stage_deltas {
            let _ = writeln!(
                out,
                "- {} [{:?}{}]: {} s -> {} s ({}%), {} -> {} slots/s ({}%) A {} B {}",
                delta.stage,
                delta.presence,
                if delta.completed_in_both {
                    ""
                } else {
                    ", unfinished"
                },
                show(delta.a_secs),
                show(delta.b_secs),
                show(delta.delta_pct),
                show(delta.a_slots_per_sec),
                show(delta.b_slots_per_sec),
                show(delta.rate_delta_pct),
                show(delta.a_at.as_ref()),
                show(delta.b_at.as_ref())
            );
        }
    }
    let metrics = |out: &mut String, title: &str, deltas: &[MetricDelta]| {
        if deltas.is_empty() {
            return;
        }
        let _ = writeln!(out, "\n## {title}");
        for delta in deltas {
            let _ = writeln!(
                out,
                "- {}: {} -> {} ({}%)",
                delta.metric,
                show(delta.a),
                show(delta.b),
                show(delta.delta_pct)
            );
        }
    };
    metrics(&mut out, "Chain", &diff.chain_deltas);
    metrics(&mut out, "Performance", &diff.perf_deltas);
    codes(&mut out, "Codes gone in B", &diff.codes_resolved_in_b);
    codes(&mut out, "Codes changed", &diff.codes_changed);
    if !diff.omitted.is_zero() {
        let omitted = &diff.omitted;
        let _ = writeln!(
            out,
            "\n## Omitted\n- stage deltas {} chain {} perf {} new codes {} gone codes {} changed codes {} identity {} divergence {}",
            omitted.sync_stage_deltas,
            omitted.chain_deltas,
            omitted.perf_deltas,
            omitted.codes_new_in_b,
            omitted.codes_resolved_in_b,
            omitted.codes_changed,
            omitted.identity_changes,
            omitted.first_divergence
        );
    }
    out
}

fn render_columnar(diff: &LogDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {} v{}\tbudget={}\testimated={}\ttruncated={}\tcoverage_complete={}\tdivergence_inconclusive={}\tcodes_incomplete={}",
        diff.kind,
        diff.schema_version,
        diff.budget_tokens,
        diff.estimated_tokens,
        diff.truncated,
        diff.coverage_complete,
        diff.divergence_inconclusive,
        diff.codes_incomplete
    );
    let _ = writeln!(
        out,
        "# untrusted_data_policy\t{}",
        diff.untrusted_data_policy
    );
    for warning in &diff.coverage_warnings {
        let _ = writeln!(out, "# coverage_warning\t{warning}");
    }
    out.push_str("## runs\nrun\tfiles\tunreadable_files\tskipped_files\tlisting_truncated\tlines\tunparsed\tcut\tlost\tevents\terrors\twarnings\treorgs\tmax_reorg_depth\toptimistic_events\toptimistic_secs\tmissed_duties\toverflowed_codes\toverflowed_stages\toverflowed_milestones\tnode_state_unreadable\tfirst_ts\tlast_ts\tduration_secs\n");
    for (name, run) in [("A", &diff.run_a), ("B", &diff.run_b)] {
        let _ = writeln!(
            out,
            "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            run.files,
            run.unreadable_files,
            run.skipped_files,
            run.listing_truncated,
            run.lines,
            run.unparsed_lines,
            run.truncated_lines,
            run.lost_lines,
            run.events,
            run.errors,
            run.warnings,
            run.reorgs,
            reorg_depth_text(&run.reorg_tally),
            run.optimistic_events,
            show(run.optimistic_secs),
            run.missed_duties,
            run.overflowed_codes,
            run.overflowed_stages,
            run.overflowed_milestones,
            run.node_state_unreadable,
            show(run.first_ts.as_deref()),
            show(run.last_ts.as_deref()),
            show(run.duration_secs)
        );
    }
    let shared = diff.identity_shared.entries();
    if !shared.is_empty() || !diff.identity_changes.is_empty() {
        out.push_str("## identity\nfield\ta\tb\n");
        for (key, value) in shared {
            let _ = writeln!(out, "{key}\t{value}\t{value}");
        }
        for change in &diff.identity_changes {
            let _ = writeln!(
                out,
                "{}\t{}\t{}",
                change.field,
                show(change.a.as_deref()),
                show(change.b.as_deref())
            );
        }
    }
    if let Some(divergence) = &diff.first_divergence {
        let _ = writeln!(
            out,
            "## first_divergence\tindex={}\treason={}\tinconclusive={}\nrun\tkey\tts\tat",
            divergence.index, divergence.reason, diff.divergence_inconclusive
        );
        for (name, point) in [("A", &divergence.a), ("B", &divergence.b)] {
            let _ = writeln!(
                out,
                "{name}\t{}\t{}\t{}",
                show(point.key.as_deref()),
                show(point.ts.as_deref()),
                show(point.at.as_ref())
            );
        }
    }
    let codes = [
        ("new_in_b", &diff.codes_new_in_b),
        ("gone_in_b", &diff.codes_resolved_in_b),
        ("changed", &diff.codes_changed),
    ];
    if codes.iter().any(|(_, deltas)| !deltas.is_empty()) {
        out.push_str(
            "## codes\nchange\tcode\tlevel\ta_count\tb_count\tdelta\ta_at\tb_at\tmessage\n",
        );
        for (change, deltas) in codes {
            for delta in deltas {
                let _ = writeln!(
                    out,
                    "{change}\t{}\t{}\t{}\t{}\t{:+}\t{}\t{}\t{}",
                    delta.code,
                    delta.level,
                    delta.a_count,
                    delta.b_count,
                    delta.delta,
                    show(delta.a_at.as_ref()),
                    show(delta.b_at.as_ref()),
                    delta.message
                );
            }
        }
    }
    if !diff.sync_stage_deltas.is_empty() || diff.time_to_synced.is_some() {
        out.push_str("## stages\nstage\tpresence\tcompleted_in_both\ta_secs\tb_secs\tdelta_pct\ta_slots_per_sec\tb_slots_per_sec\trate_delta_pct\n");
        if let Some(total) = &diff.time_to_synced {
            let _ = writeln!(
                out,
                "time_to_synced\t-\t-\t{}\t{}\t{}\t-\t-\t-",
                show(total.a),
                show(total.b),
                show(total.delta_pct)
            );
        }
        for delta in &diff.sync_stage_deltas {
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                delta.stage,
                delta.presence,
                delta.completed_in_both,
                show(delta.a_secs),
                show(delta.b_secs),
                show(delta.delta_pct),
                show(delta.a_slots_per_sec),
                show(delta.b_slots_per_sec),
                show(delta.rate_delta_pct)
            );
        }
    }
    for (title, deltas) in [("chain", &diff.chain_deltas), ("perf", &diff.perf_deltas)] {
        if deltas.is_empty() {
            continue;
        }
        let _ = writeln!(out, "## {title}\nmetric\ta\tb\tdelta\tdelta_pct");
        for delta in deltas {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}",
                delta.metric,
                show(delta.a),
                show(delta.b),
                show(delta.delta),
                show(delta.delta_pct)
            );
        }
    }
    if !diff.omitted.is_zero() {
        let omitted = &diff.omitted;
        let _ = writeln!(
            out,
            "## omitted\nstage_deltas\tchain_deltas\tperf_deltas\tcodes_new_in_b\tcodes_resolved_in_b\tcodes_changed\tidentity_changes\tfirst_divergence\n{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            omitted.sync_stage_deltas,
            omitted.chain_deltas,
            omitted.perf_deltas,
            omitted.codes_new_in_b,
            omitted.codes_resolved_in_b,
            omitted.codes_changed,
            omitted.identity_changes,
            omitted.first_divergence
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use serde_json::Value;

    use super::*;
    use crate::{
        digest::{MAX_BUDGET_TOKENS, MIN_BUDGET_TOKENS},
        log_parser::format_millis_rfc3339,
    };

    const FORMATS: [DiffFormat; 3] = [DiffFormat::Markdown, DiffFormat::Json, DiffFormat::Columnar];

    fn ts(second: u64) -> String {
        format_millis_rfc3339(1_796_990_400_000 + second as i64 * 1_000).unwrap()
    }

    struct Run {
        version: &'static str,
        sync_secs: u64,
        import_ms: u64,
        extra_code: Option<&'static str>,
        gossip_rejects: bool,
        peers: u64,
    }

    /// A beacon run: startup, checkpoint sync (10 s), one sync episode of
    /// 100 slots, a status heartbeat, 20 imports and a shutdown.
    fn log_of(run: &Run) -> String {
        let mut out = String::new();
        let line = |second: u64, text: String, out: &mut String| {
            out.push_str(&format!("{} {text}\n", ts(second)));
        };
        line(
            0,
            format!(
                "INFO  [node] Starting ethlambda version=ethlambda/v{}/x86_64-linux/rustc-v1.97.1 command=beacon network=hoodi data_dir=/data execution=\"embedded ethrex\"",
                run.version
            ),
            &mut out,
        );
        line(
            1,
            "INFO  [node] Starting beacon checkpoint sync urls=1".to_string(),
            &mut out,
        );
        line(
            11,
            "INFO  [node] Beacon checkpoint sync complete slot=1000 fork=fulu validators=10 finalized_epoch=31 anchor_block_slot=992".to_string(),
            &mut out,
        );
        line(
            12,
            "INFO  [sync] Sync status changed current_slot=1100 head_slot=1000 syncing=true"
                .to_string(),
            &mut out,
        );
        if run.gossip_rejects {
            line(
                13,
                "WARN  [W-GOSSIP-001] [gossip] gossip messages rejected peer=x".to_string(),
                &mut out,
            );
        }
        if let Some(code) = run.extra_code {
            line(
                13,
                format!("WARN  [{code}] [sync] incident #2 opened: slow incident=2 state=opened"),
                &mut out,
            );
        }
        let synced = 12 + run.sync_secs;
        line(
            synced,
            "INFO  [sync] Sync status changed current_slot=1100 head_slot=1100 syncing=false"
                .to_string(),
            &mut out,
        );
        line(
            synced,
            format!(
                "INFO  [node] Node status mode=beacon slot=1100 head_slot=1100 head_lag_slots=1 finalized_epoch=32 finality_lag_epochs=2 peers={}",
                run.peers
            ),
            &mut out,
        );
        for index in 0..20u64 {
            let slot = 1_100 + index;
            line(
                synced + 1 + index,
                format!(
                    "INFO  [beacon] Block imported successfully slot={slot} epoch={} e2e_ms={}.0ms cl_ms=10ms new_payload_ms={}ms finalized_slot=1024",
                    slot / 32,
                    run.import_ms + index % 3,
                    run.import_ms / 2
                ),
                &mut out,
            );
        }
        line(
            synced + 30,
            "INFO  [node] Shutdown complete".to_string(),
            &mut out,
        );
        out
    }

    const BASELINE: Run = Run {
        version: "1.0.0-a0a03dcc",
        sync_secs: 100,
        import_ms: 50,
        extra_code: None,
        gossip_rejects: true,
        peers: 40,
    };

    const CANDIDATE: Run = Run {
        version: "1.1.0-a0a03dcc",
        sync_secs: 200,
        import_ms: 80,
        extra_code: Some("A-SYNC-001"),
        gossip_rejects: false,
        peers: 30,
    };

    fn write_run(dir: &Path, run: &Run) {
        fs::write(dir.join("ethlambda_beacon_100.log"), log_of(run)).unwrap();
    }

    fn summarize(dir: &Path) -> RunSummary {
        summarize_run(&LogSource::Dir(dir.to_path_buf())).unwrap()
    }

    fn assert_regressions(diff: &LogDiff) {
        assert_eq!(
            diff.identity_changes,
            [FieldChange {
                field: "version",
                a: Some("ethlambda/v1.0.0-a0a03dcc/x86_64-linux/rustc-v1.97.1".to_string()),
                b: Some("ethlambda/v1.1.0-a0a03dcc/x86_64-linux/rustc-v1.97.1".to_string())
            }]
        );
        assert_eq!(diff.identity_shared.network.as_deref(), Some("hoodi"));
        assert_eq!(diff.identity_shared.mode.as_deref(), Some("beacon"));
        assert_eq!(diff.identity_shared.commit.as_deref(), Some("a0a03dcc"));
        assert_eq!(diff.identity_shared.fork.as_deref(), Some("fulu"));
        assert_eq!(diff.identity_shared.el_mode.as_deref(), Some("embedded"));
        let sync = diff
            .sync_stage_deltas
            .iter()
            .find(|delta| delta.stage == "sync 1")
            .expect("the sync episode");
        assert_eq!(sync.a_secs, Some(100.0));
        assert_eq!(sync.b_secs, Some(200.0));
        assert_eq!(sync.delta_pct, Some(100.0));
        assert_eq!(sync.a_slots_per_sec, Some(1.0));
        assert_eq!(sync.b_slots_per_sec, Some(0.5));
        assert_eq!(sync.rate_delta_pct, Some(-50.0));
        assert!(sync.completed_in_both);
        let checkpoint = diff
            .sync_stage_deltas
            .iter()
            .find(|delta| delta.stage == "checkpoint")
            .unwrap();
        assert_eq!(checkpoint.a_secs, Some(10.0));
        assert_eq!(checkpoint.delta_secs, Some(0.0));
        assert_eq!(diff.sync_stage_deltas[0].stage, "sync 1", "biggest first");
        let synced = diff.time_to_synced.as_ref().unwrap();
        assert_eq!((synced.a, synced.b), (Some(112.0), Some(212.0)));
        let p95 = diff
            .perf_deltas
            .iter()
            .find(|delta| delta.metric == "import_p95_ms")
            .unwrap();
        assert_eq!(p95.a, Some(52.0));
        assert_eq!(p95.b, Some(82.0));
        let new_payload = diff
            .perf_deltas
            .iter()
            .find(|delta| delta.metric == "new_payload_p50_ms")
            .unwrap();
        assert_eq!((new_payload.a, new_payload.b), (Some(25.0), Some(40.0)));
        let peers = diff
            .chain_deltas
            .iter()
            .find(|delta| delta.metric == "peers_last")
            .unwrap();
        assert_eq!(
            (peers.a, peers.b, peers.delta),
            (Some(40.0), Some(30.0), Some(-10.0))
        );
        let lag = diff
            .chain_deltas
            .iter()
            .find(|delta| delta.metric == "finality_lag_epochs")
            .unwrap();
        assert_eq!((lag.a, lag.b), (Some(2.0), Some(2.0)));
        assert_eq!(diff.codes_new_in_b.len(), 1);
        assert_eq!(diff.codes_new_in_b[0].code, "A-SYNC-001");
        assert_eq!(
            diff.codes_new_in_b[0]
                .b_at
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("ethlambda_beacon_100.log:5")
        );
        assert_eq!(diff.codes_resolved_in_b.len(), 1);
        assert_eq!(diff.codes_resolved_in_b[0].code, "W-GOSSIP-001");
        let divergence = diff.first_divergence.as_ref().expect("a divergence");
        assert_eq!(divergence.index, 4);
        assert_eq!(divergence.reason, "milestones");
        assert_eq!(divergence.a.key.as_deref(), Some("first W-GOSSIP-001"));
        assert_eq!(
            divergence.b.key.as_deref(),
            Some("incident opened A-SYNC-001")
        );
        assert_eq!(divergence.a.ts.as_deref(), Some(ts(13).as_str()));
        assert_eq!(
            divergence.b.at.as_ref().map(ToString::to_string).as_deref(),
            Some("ethlambda_beacon_100.log:5")
        );
        assert!(!diff.divergence_inconclusive);
        assert!(diff.coverage_complete);
    }

    #[test]
    fn two_directories_compare_identity_stages_latency_codes_and_divergence() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        write_run(b.path(), &CANDIDATE);
        let diff = compare_runs(&summarize(a.path()), &summarize(b.path()), 4_000);
        assert_regressions(&diff);

        // node_state.json wins over the startup line for identity, and the
        // logs fill what it leaves out.
        for (dir, version) in [(&a, "v1"), (&b, "v2")] {
            fs::write(
                dir.path().join(NODE_STATE_FILE),
                crate::state::test_node_state_json(serde_json::json!({"mode": "beacon", "node": {"version": version, "commit": "bbbbbbbb", "network": "sepolia", "fork": "gloas"}, "el": {"mode": "external"}})),
            )
            .unwrap();
        }
        let diff = compare_runs(&summarize(a.path()), &summarize(b.path()), 4_000);
        assert_eq!(diff.identity_shared.commit.as_deref(), Some("bbbbbbbb"));
        assert_eq!(diff.identity_shared.network.as_deref(), Some("sepolia"));
        assert_eq!(diff.identity_shared.fork.as_deref(), Some("gloas"));
        assert_eq!(diff.identity_shared.el_mode.as_deref(), Some("external"));
        assert_eq!(diff.identity_changes.len(), 1);
        assert_eq!(diff.identity_changes[0].field, "version");
    }

    #[test]
    fn a_different_mode_network_or_el_mode_is_an_identity_change() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        fs::write(
            b.path().join("ethlambda_lean_100.log"),
            log_of(&BASELINE)
                .replace("command=beacon", "command=node")
                .replace("network=hoodi", "network=\"lean (node 3)\"")
                .replace("execution=\"embedded ethrex\"", "execution=\"none (lean)\"")
                .replace("data_dir=/data", "data_dir=/other"),
        )
        .unwrap();
        let diff = compare_runs(&summarize(a.path()), &summarize(b.path()), 4_000);
        let fields: Vec<&str> = diff.identity_changes.iter().map(|c| c.field).collect();
        assert_eq!(
            fields,
            ["mode", "network", "el_mode"],
            "datadir is not compared"
        );
        assert_eq!(diff.identity_changes[0].b.as_deref(), Some("lean"));
        assert_eq!(diff.identity_changes[2].b.as_deref(), Some("disabled"));
    }

    #[test]
    fn two_files_compare_the_same_way() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        write_run(b.path(), &CANDIDATE);
        let options = DiffOptions {
            run_a: LogSource::File(a.path().join("ethlambda_beacon_100.log")),
            run_b: LogSource::File(b.path().join("ethlambda_beacon_100.log")),
            budget_tokens: 128_000,
            format: DiffFormat::Json,
        };
        let output = render_diff(&options).unwrap();
        let value: Value = serde_json::from_str(&output).expect("valid JSON");
        assert_eq!(value["truncated"], false);
        assert_eq!(value["coverage_complete"], true);
        assert_eq!(value["untrusted_data_policy"], UNTRUSTED_DATA_POLICY);
        assert_eq!(value["kind"], "ethlambda.logs.diff");
        let run_a = summarize_run(&options.run_a).unwrap();
        let run_b = summarize_run(&options.run_b).unwrap();
        assert_regressions(&compare_runs(&run_a, &run_b, 4_000));
        assert_eq!(run_a.time_to_synced_secs, Some(112.0));
        assert_eq!(run_a.imports, 20);
        // The head is the last one the node reported (its status line), not
        // the highest block imported, which may sit on a side branch.
        assert_eq!(run_a.chain.head_slot, Some(1_100));
        assert_eq!(run_a.chain.head_lag_slots, Some(1));
    }

    #[test]
    fn identical_runs_have_no_changes() {
        let dir = crate::test_tempdir().unwrap();
        write_run(dir.path(), &BASELINE);
        let source = LogSource::Dir(dir.path().to_path_buf());
        let output = render_diff(&DiffOptions {
            run_a: source.clone(),
            run_b: source,
            budget_tokens: 4_000,
            format: DiffFormat::Json,
        })
        .unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert!(value.get("first_divergence").is_none(), "{value}");
        assert!(value.get("identity_changes").is_none());
        assert!(value.get("codes_new_in_b").is_none());
        assert!(value.get("codes_changed").is_none());
        assert_eq!(value["divergence_inconclusive"], false);
    }

    /// A side branch's block above the canonical head never inflates how far
    /// an unfinished sync got, or how fast: its slots run to the canonical
    /// head (here from a head optimism change). With no head reported since
    /// the stage started, how far it got is unknown, not zero.
    #[test]
    fn a_higher_side_branch_import_never_inflates_an_unfinished_sync() {
        let run_of = |log: String| {
            let dir = crate::test_tempdir().unwrap();
            fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
            summarize(dir.path())
        };
        let run = run_of(format!(
            "{} INFO  [sync] Sync status changed current_slot=200 head_slot=10 syncing=true\n\
             {} INFO  [beacon] Head optimism changed head_slot=40 head_root=0xabcdef01 optimistic=true\n\
             {} INFO  [beacon] Block imported successfully slot=190 e2e_ms=5\n",
            ts(0),
            ts(30),
            ts(60)
        ));
        let stage = &run.stages[0];
        assert!(!stage.completed);
        assert_eq!(stage.elapsed_secs, Some(60.0));
        assert_eq!(stage.slots, Some(30), "to the canonical head, not slot 190");
        assert_eq!(stage.slots_per_sec, Some(0.5));
        assert_eq!(run.chain.head_slot, Some(40));

        let run = run_of(format!(
            "{} INFO  [sync] Sync status changed current_slot=200 head_slot=10 syncing=true\n\
             {} INFO  [beacon] Block imported successfully slot=190 e2e_ms=5\n",
            ts(0),
            ts(60)
        ));
        let stage = &run.stages[0];
        assert_eq!(stage.elapsed_secs, Some(60.0));
        assert_eq!((stage.slots, stage.slots_per_sec), (None, None));

        // A checkpoint sync's completion is only the fetch, which the node
        // may still refuse: no head until the anchor is installed.
        let fetched = format!(
            "{} INFO  [sync] Checkpoint sync complete slot=1000 validators=4 finalized_slot=990 anchor_block_slot=990\n",
            ts(0)
        );
        assert_eq!(run_of(fetched.clone()).chain.head_slot, None);
        let run = run_of(format!(
            "{fetched}{} INFO  [node] Canonical anchor installed head_slot=990 head_root=0xabcdef01\n",
            ts(1)
        ));
        assert_eq!(run.chain.head_slot, Some(990));
    }

    /// The same run told by the current lines (an import line without
    /// checkpoints, and one line when a checkpoint moves) compares equal to
    /// the one told by the older lines.
    #[test]
    fn the_current_and_the_older_import_lines_make_the_same_run() {
        let older = log_of(&BASELINE);
        let checkpoint = format!(
            "{} INFO  [beacon] Checkpoint head=1100 justified=1056 finalized=1024 finalized_root=0xb64e..197e\n",
            ts(BASELINE.sync_secs + 13)
        );
        let mut current = String::new();
        for line in older.lines() {
            if line.contains("slot=1101 ") {
                current.push_str(&checkpoint);
            }
            let line = line
                .replace("Block imported successfully", "Imported block")
                .replace(" finalized_slot=1024", "");
            current.push_str(&line);
            current.push('\n');
        }
        let [older, current] = [older, current].map(|log| {
            let dir = crate::test_tempdir().unwrap();
            fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
            summarize(dir.path())
        });
        assert_eq!(current.imports, 20);
        assert_eq!(current.import_ms, older.import_ms);
        assert_eq!(current.cl_ms, older.cl_ms);
        assert_eq!(current.new_payload_ms, older.new_payload_ms);
        assert_eq!(current.chain.finalized_slot, Some(1_024));
        assert_eq!(current.chain, older.chain);
        let diff = compare_runs(&older, &current, 4_000);
        assert!(diff.first_divergence.is_none(), "{diff:?}");
        assert!(
            diff.perf_deltas
                .iter()
                .all(|delta| delta.delta.unwrap_or(0.0) == 0.0),
            "{diff:?}"
        );
    }

    /// A run whose last line is torn (the writer stopped mid-line) takes no
    /// finalized slot from it, even one that reads higher than the run's
    /// real one, since its last value may have lost digits. The cut still
    /// leaves both the comparison's coverage and its divergence qualified.
    #[test]
    fn a_torn_progress_line_records_no_finalized_slot() {
        let torn = |text: &str| {
            let dir = crate::test_tempdir().unwrap();
            // `10560` cut to `1056`, with no newline after it.
            let log = format!("{}{} INFO  [beacon] {text}", log_of(&BASELINE), ts(150));
            fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
            let run = summarize(dir.path());
            assert_eq!(
                (run.truncated_lines, run.lost_lines),
                (1, 0),
                "the premise: the torn line was read as an event"
            );
            assert!(!run.is_complete());
            assert_eq!(run.chain.finalized_slot, Some(1_024), "{text}");
            run
        };
        let run_a = torn("Sync status head=1100 justified=1088 finalized=1056");
        let run_b = torn("Checkpoint head=1100 justified=1088 finalized=1056");
        let diff = compare_runs(&run_a, &run_b, 128_000);
        assert!(!diff.coverage_complete);
        assert!(diff.divergence_inconclusive);
    }

    /// A run whose last line is a torn status line takes no peer count,
    /// finalized epoch or head lag from it: its last value may have lost
    /// digits, `peers=40` cut to `peers=4`.
    #[test]
    fn a_torn_status_line_records_no_peers_epoch_or_lag() {
        for text in [
            "INFO  [beacon] Sync status head=1130 justified=1120 finalized=1088 pending=0 peers=4",
            "INFO  [node] Node status mode=beacon slot=1130 head_slot=1121 head_lag_slots=9 finalized_epoch=33 peers=4",
        ] {
            let dir = crate::test_tempdir().unwrap();
            // No newline after the last line.
            let log = format!("{}{} {text}", log_of(&BASELINE), ts(150));
            fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
            let run = summarize(dir.path());
            assert_eq!(
                (run.truncated_lines, run.lost_lines),
                (1, 0),
                "the premise: the torn line was read as an event"
            );
            assert_eq!(run.chain.peers_min, Some(40.0), "{text}");
            assert_eq!(run.chain.peers_last, Some(40.0), "{text}");
            assert_eq!(run.chain.head_lag_slots, Some(1), "{text}");
            assert_eq!(run.chain.finalized_epoch, Some(32), "{text}");
        }
    }

    /// The heartbeat of a syncing node says how far an unfinished sync got.
    #[test]
    fn a_syncing_heartbeat_measures_an_unfinished_sync() {
        let dir = crate::test_tempdir().unwrap();
        let log = format!(
            "{} INFO  [sync] Sync status changed current_slot=200 head_slot=10 syncing=true\n\
             {} INFO  [beacon] Sync status head=40 justified=32 finalized=0 pending=2 peers=9\n\
             {} INFO  [beacon] Imported block slot=190 e2e_ms=5ms\n",
            ts(0),
            ts(30),
            ts(60)
        );
        fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
        let run = summarize(dir.path());
        assert_eq!(run.stages[0].slots, Some(30), "{:?}", run.stages);
        assert_eq!(run.chain.head_slot, Some(40));
        assert_eq!(run.chain.finalized_slot, Some(0));
        assert_eq!(run.chain.peers_last, Some(9.0));
        assert_eq!(run.imports, 1);
    }

    #[test]
    fn an_unfinished_sync_episode_runs_to_the_last_event() {
        let dir = crate::test_tempdir().unwrap();
        let log = format!(
            "{} INFO  [sync] Sync status changed current_slot=100 head_slot=10 syncing=true\n{} INFO  [node] Node status mode=beacon head_slot=60\n{} INFO  [beacon] Block imported successfully slot=58 e2e_ms=5\n",
            ts(0),
            ts(45),
            ts(50)
        );
        fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
        let run = summarize(dir.path());
        assert_eq!(run.stages.len(), 1);
        let stage = &run.stages[0];
        assert_eq!(stage.stage, "sync 1");
        assert!(!stage.completed);
        assert_eq!(stage.elapsed_secs, Some(50.0));
        assert_eq!(stage.slots, Some(50));
        assert_eq!(stage.slots_per_sec, Some(1.0));
        assert_eq!(run.time_to_synced_secs, None);
    }

    #[test]
    fn the_budget_holds_in_both_formats() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        // Many codes on both sides, so there is plenty to shed.
        let mut log_a = log_of(&BASELINE);
        let mut log_b = log_of(&CANDIDATE);
        for index in 0..100 {
            log_a.push_str(&format!(
                "{} WARN  [W-X{index:03}-001] [p2p] warning number {index} with a long message to take room\n",
                ts(1_000 + index)
            ));
            for _ in 0..(index % 3) {
                log_b.push_str(&format!(
                    "{} WARN  [W-X{index:03}-001] [p2p] warning number {index} with a long message to take room\n",
                    ts(1_000 + index)
                ));
            }
            log_b.push_str(&format!(
                "{} ERROR [store] failure {index} kind{index} nothing alike\n",
                ts(2_000 + index)
            ));
        }
        fs::write(a.path().join("ethlambda_beacon_100.log"), log_a).unwrap();
        fs::write(b.path().join("ethlambda_beacon_100.log"), log_b).unwrap();
        for format in FORMATS {
            for budget in [MIN_BUDGET_TOKENS, 500, 1_000, 1_500, 4_000] {
                let output = render_diff(&DiffOptions {
                    run_a: LogSource::Dir(a.path().to_path_buf()),
                    run_b: LogSource::Dir(b.path().to_path_buf()),
                    budget_tokens: budget,
                    format,
                })
                .unwrap();
                assert!(
                    estimate_tokens(&output) <= budget,
                    "{format:?} {budget}: {}",
                    estimate_tokens(&output)
                );
                // The bound itself: one token per byte at most.
                assert!(output.len() <= budget, "{format:?} {budget}");
                assert!(output.contains(UNTRUSTED_DATA_POLICY));
                assert!(output.contains("coverage_complete"), "{format:?} {budget}");
                assert!(
                    output.contains("divergence_inconclusive"),
                    "{format:?} {budget}"
                );
                if format == DiffFormat::Json {
                    let value: Value = serde_json::from_str(&output).expect("valid JSON");
                    if value.get("estimated_tokens").is_some() {
                        assert_eq!(value["estimated_tokens"], estimate_tokens(&output));
                    }
                    if budget <= 1_500 {
                        assert_eq!(value["truncated"], true);
                    }
                }
            }
        }
    }

    #[test]
    fn an_unreadable_file_makes_the_comparison_incomplete_in_both_formats() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        write_run(b.path(), &BASELINE);
        fs::write(
            b.path().join("ethlambda_beacon_200.log"),
            format!("{} WARN  [W-GOSSIP-001] [gossip] later\n", ts(5_000)),
        )
        .unwrap();
        // The file goes away between the listing and the read.
        let opened = LogSource::Dir(b.path().to_path_buf()).open().unwrap();
        fs::remove_file(b.path().join("ethlambda_beacon_200.log")).unwrap();
        let run_b = summarize_run(&LogSource::Opened(opened.clone())).unwrap();
        assert_eq!(run_b.unreadable_files, 1);
        assert_eq!(run_b.truncated_lines, 0);
        assert!(!run_b.is_complete());
        let run_a = summarize(a.path());
        assert!(run_a.is_complete());
        let diff = compare_runs(&run_a, &run_b, 4_000);
        assert!(!diff.coverage_complete);
        assert!(
            diff.divergence_inconclusive,
            "same milestones, but B was not read whole"
        );
        assert!(diff.codes_incomplete);
        assert_eq!(
            diff.coverage_warnings,
            ["run B: 1 log files could not be opened or read to the end"]
        );
        for format in FORMATS {
            let output = render_diff(&DiffOptions {
                run_a: LogSource::Dir(a.path().to_path_buf()),
                run_b: LogSource::Opened(opened.clone()),
                budget_tokens: 4_000,
                format,
            })
            .unwrap();
            assert!(
                output.contains("could not be opened or read"),
                "{format:?}: {output}"
            );
            match format {
                DiffFormat::Json => {
                    let value: Value = serde_json::from_str(&output).unwrap();
                    assert_eq!(value["run_b"]["unreadable_files"], 1);
                    assert_eq!(value["run_a"]["unreadable_files"], 0);
                    assert_eq!(value["coverage_complete"], false);
                    assert_eq!(value["divergence_inconclusive"], true);
                    assert_eq!(value["codes_incomplete"], true);
                }
                DiffFormat::Markdown => {
                    assert!(
                        output.contains("2 files (1 unreadable, 0 skipped)"),
                        "{output}"
                    );
                    assert!(output.contains("coverage incomplete"), "{output}");
                    assert!(output.contains("divergence_inconclusive=true"), "{output}");
                    assert!(output.contains("## Coverage (incomplete)"), "{output}");
                    assert!(output.contains("inconclusive"), "{output}");
                }
                DiffFormat::Columnar => {
                    assert!(output.contains("coverage_complete=false"), "{output}");
                    assert!(output.contains("divergence_inconclusive=true"), "{output}");
                    assert!(output.contains("\nB\t2\t1\t0\tfalse\t"), "{output}");
                }
            }
        }
        // Complete runs say so too.
        let complete = render_diff(&DiffOptions {
            run_a: LogSource::Dir(a.path().to_path_buf()),
            run_b: LogSource::Dir(a.path().to_path_buf()),
            budget_tokens: 4_000,
            format: DiffFormat::Json,
        })
        .unwrap();
        let value: Value = serde_json::from_str(&complete).unwrap();
        assert_eq!(value["coverage_complete"], true);
        assert!(value.get("coverage_warnings").is_none());
        assert_eq!(value["divergence_inconclusive"], false);
    }

    #[test]
    fn every_coverage_gap_makes_the_divergence_inconclusive() {
        let dir = crate::test_tempdir().unwrap();
        write_run(dir.path(), &BASELINE);
        let whole = summarize(dir.path());
        assert!(whole.is_complete());
        type Gap = fn(&mut RunSummary);
        let gaps: [(&str, Gap); 9] = [
            ("lost_lines", |run| run.lost_lines = 1),
            ("truncated_lines", |run| run.truncated_lines = 1),
            ("unreadable_files", |run| run.unreadable_files = 1),
            ("skipped_files", |run| run.skipped_files = 1),
            ("listing_truncated", |run| run.listing_truncated = true),
            ("node_state_unreadable", |run| {
                run.node_state_unreadable = true
            }),
            ("overflowed_milestones", |run| run.overflowed_milestones = 1),
            ("overflowed_codes", |run| run.overflowed_codes = 1),
            ("overflowed_stages", |run| run.overflowed_stages = 1),
        ];
        for (name, gap) in gaps {
            let mut gapped = whole.clone();
            gap(&mut gapped);
            assert!(!gapped.is_complete(), "{name}");
            for (a, b) in [(&whole, &gapped), (&gapped, &whole)] {
                let diff = compare_runs(a, b, 4_000);
                assert!(diff.divergence_inconclusive, "{name}");
                assert!(!diff.coverage_complete, "{name}");
                assert_eq!(diff.coverage_warnings.len(), 1, "{name}");
                for format in FORMATS {
                    for budget in [MIN_BUDGET_TOKENS, 4_000] {
                        let mut diff = diff.clone();
                        diff.budget_tokens = budget;
                        let output = fit_diff_to_budget(diff, format);
                        assert!(output.len() <= budget, "{name} {format:?} {budget}");
                        assert!(output.contains(UNTRUSTED_DATA_POLICY), "{name} {format:?}");
                        match format {
                            DiffFormat::Json => {
                                let value: Value = serde_json::from_str(&output).unwrap();
                                assert_eq!(value["divergence_inconclusive"], true, "{name}");
                                assert_eq!(value["coverage_complete"], false, "{name}");
                            }
                            DiffFormat::Markdown | DiffFormat::Columnar => {
                                assert!(
                                    output.contains("divergence_inconclusive=true"),
                                    "{name} {budget}: {output}"
                                );
                                assert!(output.contains("coverage_complete=false"), "{name}");
                            }
                        }
                    }
                }
            }
        }
    }

    /// A log file the listing finds but cannot open (`entry` makes it in
    /// `dir`) is counted, never silently left out.
    #[cfg(unix)]
    fn assert_an_unopenable_log_file_is_counted(entry: impl Fn(&Path)) {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        write_run(b.path(), &CANDIDATE);
        entry(&b.path().join("ethlambda_unreadable.log"));
        let run_b = summarize(b.path());
        assert_eq!(run_b.files, 1, "only the readable file is read");
        assert!(run_b.unreadable_files >= 1);
        assert!(!run_b.is_complete());
        let run_a = summarize(a.path());
        let diff = compare_runs(&run_a, &run_b, 128_000);
        assert!(!diff.coverage_complete);
        assert!(diff.codes_incomplete);
        // The milestones part, and the part is still inconclusive: the file
        // not read may hold an earlier one.
        assert!(diff.first_divergence.is_some());
        assert!(diff.divergence_inconclusive);
        assert_eq!(
            diff.coverage_warnings,
            ["run B: 1 log files could not be opened or read to the end"]
        );
        for format in FORMATS {
            let output = render_diff(&DiffOptions {
                run_a: LogSource::Dir(a.path().to_path_buf()),
                run_b: LogSource::Dir(b.path().to_path_buf()),
                budget_tokens: 128_000,
                format,
            })
            .unwrap();
            if format == DiffFormat::Json {
                let value: Value = serde_json::from_str(&output).unwrap();
                assert_eq!(value["coverage_complete"], false);
                assert!(value["run_b"]["unreadable_files"].as_u64() >= Some(1));
                assert_eq!(value["divergence_inconclusive"], true);
                assert_eq!(value["codes_incomplete"], true);
                assert!(value["first_divergence"].is_object(), "{value}");
            } else if format == DiffFormat::Markdown {
                assert!(output.contains("coverage incomplete"), "{output}");
                assert!(output.contains("could not be opened"), "{output}");
                assert!(
                    output.contains("- inconclusive: input coverage was incomplete"),
                    "{output}"
                );
            } else {
                assert!(output.contains("coverage_complete=false"), "{output}");
                assert!(output.contains("could not be opened"), "{output}");
                assert!(output.contains("inconclusive=true"), "{output}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_named_like_a_log_file_makes_the_comparison_inconclusive() {
        let outside = crate::test_tempdir().unwrap();
        write_run(outside.path(), &BASELINE);
        assert_an_unopenable_log_file_is_counted(|path| {
            std::os::unix::fs::symlink(outside.path().join("ethlambda_beacon_100.log"), path)
                .unwrap()
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_named_like_a_log_file_makes_the_comparison_inconclusive() {
        assert_an_unopenable_log_file_is_counted(crate::log_parser::make_fifo);
    }

    #[test]
    fn capacity_overflows_make_the_comparison_incomplete() {
        let dir = crate::test_tempdir().unwrap();
        let mut log = log_of(&BASELINE);
        // More sync episodes (each a stage and two milestones) and codes than
        // a run keeps.
        for index in 0..(MAX_RUN_MILESTONES as u64 + 20) {
            log.push_str(&format!(
                "{} INFO  [sync] Sync status changed current_slot={index} head_slot={index} syncing={}\n",
                ts(3_000 + index),
                index % 2 == 0
            ));
        }
        for index in 0..(MAX_CODES as u64 + 7) {
            log.push_str(&format!(
                "{} WARN  [W-Y{index:03}-001] [p2p] warning {index}\n",
                ts(4_000 + index)
            ));
        }
        fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
        let run = summarize(dir.path());
        assert!(run.overflowed_milestones > 0);
        assert!(run.overflowed_stages > 0);
        assert!(run.overflowed_codes >= 7);
        assert!(!run.is_complete());
        // The same run twice: no divergence in the part kept, which ended
        // before the run did.
        let diff = compare_runs(&run, &run, 4_000);
        assert!(diff.first_divergence.is_none());
        assert!(!diff.coverage_complete);
        assert!(diff.divergence_inconclusive);
        assert!(diff.codes_incomplete);
        for (needle, count) in [
            ("milestones past", 2),
            ("stages past", 2),
            ("codes past", 2),
        ] {
            assert_eq!(
                diff.coverage_warnings
                    .iter()
                    .filter(|warning| warning.contains(needle))
                    .count(),
                count,
                "{needle}: {:?}",
                diff.coverage_warnings
            );
        }
        let markdown = fit_diff_to_budget(diff.clone(), DiffFormat::Markdown);
        assert!(
            markdown
                .contains("none in the part compared; inconclusive: input coverage was incomplete"),
            "{markdown}"
        );
        for needle in ["milestones past", "stages past", "codes past"] {
            assert!(markdown.contains(needle), "{needle}: {markdown}");
        }
        let json: Value =
            serde_json::from_str(&fit_diff_to_budget(diff, DiffFormat::Json)).unwrap();
        assert_eq!(json["coverage_complete"], false);
        assert_eq!(json["divergence_inconclusive"], true);
        assert!(json["coverage_warnings"].as_array().unwrap().len() >= 6);

        // Against a whole run: the code lists carry the qualifier, and a
        // divergence found in the part kept stands, qualified.
        let baseline = crate::test_tempdir().unwrap();
        write_run(baseline.path(), &BASELINE);
        let whole = summarize(baseline.path());
        let diff = compare_runs(&run, &whole, 128_000);
        assert!(diff.codes_incomplete);
        assert!(!diff.codes_resolved_in_b.is_empty());
        assert_eq!(
            diff.first_divergence
                .as_ref()
                .map(|divergence| divergence.reason),
            Some("milestones")
        );
        assert!(diff.divergence_inconclusive);
        let markdown = fit_diff_to_budget(diff, DiffFormat::Markdown);
        assert!(
            markdown.contains("## Codes gone in B (may be incomplete"),
            "{markdown}"
        );
        assert!(markdown.contains("run A: "), "{markdown}");
        assert!(
            markdown.contains("milestones) (inconclusive)\n"),
            "{markdown}"
        );
    }

    #[test]
    fn a_code_overflow_alone_makes_the_divergence_inconclusive() {
        let dir = crate::test_tempdir().unwrap();
        let mut log = log_of(&BASELINE);
        // More codes than a run keeps, but far fewer milestones than it keeps:
        // the codes past the limit never get their first-sighting milestone.
        for index in 0..(MAX_CODES as u64 + 7) {
            log.push_str(&format!(
                "{} WARN  [W-Y{index:03}-001] [p2p] warning {index}\n",
                ts(4_000 + index)
            ));
        }
        fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
        let run = summarize(dir.path());
        // The baseline log's own W-GOSSIP-001 takes one of the kept slots.
        assert_eq!(run.overflowed_codes, 8);
        assert_eq!(run.overflowed_milestones, 0);
        assert!(!run.events_missing());
        let baseline = crate::test_tempdir().unwrap();
        write_run(baseline.path(), &BASELINE);
        let whole = summarize(baseline.path());
        assert!(whole.is_complete());
        let diff = compare_runs(&whole, &run, 128_000);
        assert!(diff.first_divergence.is_some());
        assert!(diff.divergence_inconclusive);
        assert!(diff.codes_incomplete);
        let json: Value =
            serde_json::from_str(&fit_diff_to_budget(diff, DiffFormat::Json)).unwrap();
        assert_eq!(json["divergence_inconclusive"], true, "{json}");
        assert!(json["first_divergence"].is_object(), "{json}");
    }

    #[test]
    fn a_divergence_dropped_for_the_budget_is_never_reported_as_none() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        let mut log = log_of(&CANDIDATE);
        // A lost line makes B incomplete, so the divergence is inconclusive.
        log.push_str(
            &(serde_json::json!({
                "timestamp": ts(9_000),
                "level": "ERROR",
                "message": "x".repeat(MAX_LINE_BYTES + 10),
            })
            .to_string()
                + "\n"),
        );
        fs::write(b.path().join("ethlambda_beacon_100.log"), log).unwrap();
        let run_a = summarize(a.path());
        let run_b = summarize(b.path());
        let mut dropped = 0;
        for budget in (MIN_BUDGET_TOKENS..=2_500).step_by(10) {
            let diff = compare_runs(&run_a, &run_b, budget);
            assert!(diff.first_divergence.is_some() && diff.divergence_inconclusive);
            let markdown = fit_diff_to_budget(diff.clone(), DiffFormat::Markdown);
            assert!(markdown.len() <= budget, "{budget}");
            assert!(
                !markdown.contains("none in the part compared"),
                "{budget}: {markdown}"
            );
            assert!(
                markdown.contains("divergence_inconclusive=true"),
                "{budget}"
            );
            if markdown.contains("dropped to fit the budget") {
                dropped += 1;
                assert!(!markdown.contains("## First divergence (#"), "{markdown}");
            }
            let json: Value =
                serde_json::from_str(&fit_diff_to_budget(diff, DiffFormat::Json)).unwrap();
            assert_eq!(json["divergence_inconclusive"], true, "{budget}");
            if json.get("first_divergence").is_none() && json.get("omitted").is_some() {
                assert_eq!(json["omitted"]["first_divergence"], 1, "{budget}: {json}");
            }
        }
        assert!(dropped > 0, "no budget dropped the divergence");
    }

    #[test]
    fn a_json_line_cut_past_parsing_makes_the_comparison_incomplete() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        let line = |pad: usize| {
            serde_json::json!({
                "timestamp": ts(1),
                "level": "ERROR",
                "component": "store",
                "code": "E-STORE-001",
                "message": "Database write failed",
                "fields": {"pad": "x".repeat(pad)},
            })
            .to_string()
                + "\n"
        };
        let start = serde_json::json!({
            "timestamp": ts(0),
            "level": "INFO",
            "component": "logs",
            "event_id": "node.started",
            "message": "Starting ethlambda",
            "fields": {"version": "ethlambda/v1.0.0-a0a03dcc/x", "command": "beacon"},
        })
        .to_string()
            + "\n";
        fs::write(
            a.path().join("ethlambda_beacon_1.log"),
            start.clone() + &line(10),
        )
        .unwrap();
        fs::write(
            b.path().join("ethlambda_beacon_1.log"),
            start + &line(MAX_LINE_BYTES + 10),
        )
        .unwrap();
        let run_a = summarize(a.path());
        let run_b = summarize(b.path());
        assert_eq!((run_b.truncated_lines, run_b.lost_lines), (1, 1));
        assert!(run_a.is_complete());
        assert!(!run_b.is_complete());
        let diff = compare_runs(&run_a, &run_b, 128_000);
        // B's only E-STORE-001 was on the lost line: "gone in B" is qualified.
        assert_eq!(diff.codes_resolved_in_b[0].code, "E-STORE-001");
        assert!(!diff.coverage_complete);
        assert!(diff.codes_incomplete);
        // The lost line is why the milestones part: the divergence found is
        // qualified, not taken as real.
        let divergence = diff.first_divergence.as_ref().expect("a divergence");
        assert_eq!(divergence.a.key.as_deref(), Some("first E-STORE-001"));
        assert!(divergence.b.key.is_none());
        assert!(diff.divergence_inconclusive);
        let json: Value =
            serde_json::from_str(&fit_diff_to_budget(diff.clone(), DiffFormat::Json)).unwrap();
        assert_eq!(json["coverage_complete"], false);
        assert_eq!(json["codes_incomplete"], true);
        assert_eq!(json["divergence_inconclusive"], true);
        assert!(json["first_divergence"].is_object(), "{json}");
        assert!(
            json["coverage_warnings"][0]
                .as_str()
                .unwrap()
                .contains("could not be read as events"),
            "{json}"
        );
        let markdown = fit_diff_to_budget(diff, DiffFormat::Markdown);
        assert!(
            markdown.contains("could not be read as events"),
            "{markdown}"
        );
        assert!(
            markdown.contains("## Codes gone in B (may be incomplete"),
            "{markdown}"
        );
    }

    #[test]
    fn cut_and_unparsed_lines_are_shown_in_both_formats() {
        let dir = crate::test_tempdir().unwrap();
        let mut log = log_of(&BASELINE);
        log.push_str("=== banner ===\n");
        log.push_str(&format!(
            "{} WARN  [W-GOSSIP-001] [gossip] long {}\n",
            ts(9_000),
            "x".repeat(MAX_LINE_BYTES + 10)
        ));
        fs::write(dir.path().join("ethlambda_beacon_100.log"), log).unwrap();
        let run = summarize(dir.path());
        assert_eq!((run.truncated_lines, run.unparsed_lines), (1, 1));
        // The cut line's event, code and message still count, but its fields
        // past the cut are gone: the run was not read whole.
        // One from the run, one the cut line.
        assert_eq!(run.codes["W-GOSSIP-001"].count, 2);
        assert!(!run.is_complete());
        let diff = compare_runs(&run, &run, 4_000);
        assert!(diff.divergence_inconclusive);
        let json: Value =
            serde_json::from_str(&fit_diff_to_budget(diff.clone(), DiffFormat::Json)).unwrap();
        assert_eq!(json["run_a"]["truncated_lines"], 1);
        assert_eq!(json["run_a"]["unparsed_lines"], 1);
        assert_eq!(json["coverage_complete"], false);
        assert_eq!(json["divergence_inconclusive"], true);
        assert!(
            json["coverage_warnings"][0]
                .as_str()
                .unwrap()
                .contains("their fields past the cut may be missing"),
            "{json}"
        );
        let markdown = fit_diff_to_budget(diff, DiffFormat::Markdown);
        assert!(
            markdown.contains("(1 unparsed, 1 cut, 0 lost)"),
            "{markdown}"
        );
    }

    #[test]
    fn optimistic_time_runs_from_each_change_to_the_next() {
        let dir = crate::test_tempdir().unwrap();
        let line = |second: u64, text: &str| format!("{} {text}\n", ts(second));
        let log = [
            line(0, "INFO  [node] Node status mode=beacon head_slot=1 optimistic=false"),
            line(10, "WARN  [W-EL-002] [engine] Execution client has not validated the head's payload; marking it optimistic slot=2"),
            line(40, "INFO  [node] Node status mode=beacon head_slot=3 optimistic=false"),
            line(100, "INFO  [node] Node status mode=beacon head_slot=4 optimistic=true"),
            line(130, "INFO  [beacon] Block imported successfully slot=5 e2e_ms=5"),
        ]
        .concat();
        fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
        let run = summarize(dir.path());
        // 10..40, then 100 to the last event read (130).
        assert_eq!(run.optimistic_secs, Some(60.0));
        assert_eq!(run.optimistic_events, 1);
        // The head is the last reported, not the block imported after it.
        assert_eq!(run.chain.head_slot, Some(4));
        let diff = compare_runs(&run, &run, 4_000);
        let delta = diff
            .chain_deltas
            .iter()
            .find(|delta| delta.metric == "optimistic_secs")
            .unwrap();
        assert_eq!((delta.a, delta.b), (Some(60.0), Some(60.0)));
        // A run that says nothing about optimism has no optimistic time.
        let quiet = crate::test_tempdir().unwrap();
        write_run(quiet.path(), &BASELINE);
        assert_eq!(summarize(quiet.path()).optimistic_secs, None);
    }

    /// While the node syncs its status heartbeat is quiet: the line it logs
    /// when the head's optimism changes closes the period at that moment,
    /// not at the end of the run.
    #[test]
    fn a_head_validated_while_syncing_ends_its_optimistic_time_then() {
        let dir = crate::test_tempdir().unwrap();
        let line = |second: u64, text: &str| format!("{} {text}\n", ts(second));
        let log = [
            line(0, "INFO  [sync] Sync status changed current_slot=100 head_slot=10 syncing=true"),
            line(10, "INFO  [beacon] Head optimism changed head_slot=11 head_root=0xabcdef01 optimistic=true"),
            line(40, "INFO  [beacon] Head optimism changed head_slot=12 head_root=0xabcdef02 optimistic=false"),
            line(1_000, "INFO  [beacon] Block imported successfully slot=90 e2e_ms=5"),
        ]
        .concat();
        fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
        assert_eq!(summarize(dir.path()).optimistic_secs, Some(30.0));
    }

    /// Finality lag is the node's own canonical reading, never the epoch of
    /// whatever block was imported last, which may be on a side branch.
    #[test]
    fn finality_lag_comes_from_the_status_line_not_an_imported_block() {
        let dir = crate::test_tempdir().unwrap();
        let line = |second: u64, text: &str| format!("{} {text}\n", ts(second));
        let log = [
            line(0, "INFO  [node] Node status mode=beacon head_slot=100 finalized_epoch=1 finality_lag_epochs=2"),
            // A side branch's block, far above the head.
            line(1, "INFO  [beacon] Block imported successfully slot=900 epoch=28 e2e_ms=5"),
        ]
        .concat();
        fs::write(dir.path().join("ethlambda_beacon_1.log"), log).unwrap();
        assert_eq!(summarize(dir.path()).chain.finality_lag_epochs, Some(2));
    }

    #[test]
    fn a_columnar_diff_holds_tab_separated_sections() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        write_run(a.path(), &BASELINE);
        write_run(b.path(), &CANDIDATE);
        let options = DiffOptions {
            run_a: LogSource::Dir(a.path().to_path_buf()),
            run_b: LogSource::Dir(b.path().to_path_buf()),
            budget_tokens: 128_000,
            format: "tsv".parse().unwrap(),
        };
        assert_eq!(options.format, DiffFormat::Columnar);
        let output = render_diff(&options).unwrap();
        assert!(output.starts_with("# ethlambda.logs.diff v1\t"), "{output}");
        assert!(output.contains("coverage_complete=true\tdivergence_inconclusive=false"));
        assert!(output.contains(&format!(
            "# untrusted_data_policy\t{UNTRUSTED_DATA_POLICY}\n"
        )));
        for section in ["## runs\n", "## identity\n", "## codes\n", "## perf\n"] {
            assert!(output.contains(section), "{section}: {output}");
        }
        assert!(output.contains("\nversion\tethlambda/v1.0.0"), "{output}");
        assert!(output.contains("\nnew_in_b\tA-SYNC-001\t"), "{output}");
        // Every row of a section has its header's columns.
        let runs: Vec<&str> = output
            .split("## runs\n")
            .nth(1)
            .unwrap()
            .lines()
            .take(3)
            .collect();
        let columns = runs[0].split('\t').count();
        assert!(
            runs.iter().all(|row| row.split('\t').count() == columns),
            "{runs:?}"
        );
        assert_eq!("columnar".parse::<DiffFormat>(), Ok(DiffFormat::Columnar));
        assert!("xml".parse::<DiffFormat>().is_err());
    }

    #[test]
    fn the_smallest_answer_fits_the_smallest_budget() {
        let dir = crate::test_tempdir().unwrap();
        write_run(dir.path(), &BASELINE);
        let run = summarize(dir.path());
        let base = compare_runs(&run, &run, MAX_BUDGET_TOKENS);
        // Every combination of the flags, `false` being the widest.
        for coverage_complete in [true, false] {
            for divergence_inconclusive in [true, false] {
                let mut diff = base.clone();
                diff.coverage_complete = coverage_complete;
                diff.divergence_inconclusive = divergence_inconclusive;
                for format in FORMATS {
                    let output = render_minimal(&diff, format);
                    assert!(
                        estimate_tokens(&output) <= MIN_BUDGET_TOKENS,
                        "{format:?}: {}",
                        estimate_tokens(&output)
                    );
                    assert!(output.contains(UNTRUSTED_DATA_POLICY));
                    assert!(output.ends_with('\n'));
                    if format == DiffFormat::Json {
                        let value: Value = serde_json::from_str(&output).unwrap();
                        assert_eq!(value["coverage_complete"], coverage_complete);
                        assert_eq!(value["divergence_inconclusive"], divergence_inconclusive);
                        assert_eq!(value["truncated"], true);
                        assert_eq!(value["untrusted_data_policy"], UNTRUSTED_DATA_POLICY);
                    } else {
                        let separator = if format == DiffFormat::Markdown {
                            ' '
                        } else {
                            '\t'
                        };
                        assert!(output.contains(&format!(
                            "coverage_complete={coverage_complete}{separator}divergence_inconclusive={divergence_inconclusive}"
                        )));
                    }
                    // The bound holds whatever a caller put in the public
                    // fields: the smallest answer writes the constants.
                    let mut tampered = diff.clone();
                    tampered.kind = "x";
                    tampered.untrusted_data_policy = "a much longer notice than the real one";
                    assert_eq!(render_minimal(&tampered, format), output);
                }
            }
        }
    }

    #[test]
    fn uncoded_errors_compare_by_shape() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        fs::write(
            a.path().join("ethlambda_beacon_1.log"),
            format!("{} ERROR [store] Failed to write 7 rows\n", ts(0)),
        )
        .unwrap();
        fs::write(
            b.path().join("ethlambda_beacon_1.log"),
            format!(
                "{0} ERROR [store] Failed to write 9 rows\n{0} ERROR [store] Failed to write 1 rows\n",
                ts(0)
            ),
        )
        .unwrap();
        let diff = compare_runs(&summarize(a.path()), &summarize(b.path()), 4_000);
        assert_eq!(diff.codes_changed.len(), 1);
        assert_eq!(diff.codes_changed[0].code, "error: Failed to write # rows");
        assert_eq!(diff.codes_changed[0].delta, 1);
    }

    #[test]
    fn a_restart_loop_and_repeated_forks_are_steps_of_their_own() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        let start =
            "INFO  [logs] Starting ethlambda version=ethlambda/v1.0.0-a0a03dcc/x command=beacon";
        let fulu = "INFO  [fork] Crossed a fork digest boundary epoch=100 fork=fulu fork_digest=aa";
        let gloas =
            "INFO  [fork] Crossed a fork digest boundary epoch=200 fork=gloas fork_digest=bb";
        let log = |lines: &[&str]| -> String {
            lines
                .iter()
                .enumerate()
                .map(|(index, line)| format!("{} {line}\n", ts(index as u64)))
                .collect()
        };
        fs::write(
            a.path().join("ethlambda_beacon_1.log"),
            log(&[start, fulu, gloas]),
        )
        .unwrap();
        // B restarts three times in a row before it crosses the same forks.
        fs::write(
            b.path().join("ethlambda_beacon_1.log"),
            log(&[start, start, start, fulu, gloas]),
        )
        .unwrap();
        let (run_a, run_b) = (summarize(a.path()), summarize(b.path()));
        let keys = |run: &RunSummary| -> Vec<String> {
            run.milestones.iter().map(|m| m.key.clone()).collect()
        };
        assert_eq!(
            keys(&run_a),
            [
                "node started",
                "fork activated fulu",
                "fork activated gloas"
            ]
        );
        assert_eq!(
            keys(&run_b),
            [
                "node started",
                "node started",
                "node started",
                "fork activated fulu",
                "fork activated gloas"
            ]
        );
        let divergence = compare_runs(&run_a, &run_b, 4_000)
            .first_divergence
            .unwrap();
        assert_eq!(divergence.index, 1);
        assert_eq!(divergence.a.key.as_deref(), Some("fork activated fulu"));
        assert_eq!(divergence.b.key.as_deref(), Some("node started"));
    }

    #[test]
    fn engine_latency_and_reorgs_are_compared() {
        let (a, b) = (
            crate::test_tempdir().unwrap(),
            crate::test_tempdir().unwrap(),
        );
        let log = |fcu: u64, depth: u64, optimistic: bool| {
            let mut out = String::new();
            for second in 0..10u64 {
                out.push_str(&format!(
                    "{} DEBUG [engine] forkchoiceUpdated answered corr_id=blk:{second:012x} status=Valid fcu_ms={}\n",
                    ts(second),
                    fcu + second % 2
                ));
            }
            out.push_str(&format!(
                "{} WARN  [W-FORK-001] [fork] Chain reorganized slot=10 depth={depth}\n",
                ts(10)
            ));
            if optimistic {
                out.push_str(&format!(
                    "{} WARN  [W-EL-002] [engine] Execution client has not validated the head's payload; marking it optimistic slot=11\n",
                    ts(11)
                ));
            }
            out.push_str(&format!(
                "{} WARN  [W-VAL-001] [val] Attestation duty ran past the end of its slot and was abandoned slot=12\n",
                ts(12)
            ));
            out
        };
        fs::write(a.path().join("ethlambda_beacon_1.log"), log(2, 1, false)).unwrap();
        fs::write(b.path().join("ethlambda_beacon_1.log"), log(20, 3, true)).unwrap();
        let (run_a, run_b) = (summarize(a.path()), summarize(b.path()));
        assert_eq!(run_a.fcu_ms.samples, 10);
        assert_eq!(run_b.max_reorg_depth, Some(3));
        assert_eq!((run_b.optimistic_events, run_b.missed_duties), (1, 1));
        let diff = compare_runs(&run_a, &run_b, 128_000);
        let fcu = diff
            .perf_deltas
            .iter()
            .find(|delta| delta.metric == "fcu_p95_ms")
            .unwrap();
        assert_eq!((fcu.a, fcu.b), (Some(3.0), Some(21.0)));
        let optimistic = diff
            .chain_deltas
            .iter()
            .find(|delta| delta.metric == "optimistic_events")
            .unwrap();
        assert_eq!((optimistic.a, optimistic.b), (Some(0.0), Some(1.0)));
        // Only B's reorg is deep: the milestones part there.
        let divergence = diff.first_divergence.unwrap();
        assert_eq!(divergence.b.key.as_deref(), Some("deep reorg"));
        assert_eq!(divergence.a.key.as_deref(), Some("first W-FORK-001"));
        assert_eq!(diff.run_b.reorgs, 1);
        // The public diff carries the deepest reorg typed, a number and its
        // kind, and the text layouts word it from the same tally.
        assert_eq!(
            (diff.run_b.max_reorg_depth, diff.run_b.max_reorg_depth_kind),
            (Some(3), Some("exact"))
        );
        let json = serde_json::to_value(&diff.run_b).unwrap();
        assert_eq!(json["max_reorg_depth"], 3);
        assert_eq!(json["max_reorg_depth_kind"], "exact");
        assert!(json.get("reorg_tally").is_none(), "{json}");
        assert_eq!(reorg_depth_text(&diff.run_b.reorg_tally), "3");
    }
}
