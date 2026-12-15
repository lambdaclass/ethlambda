//! Incident lifecycles for conditions that persist: an execution client that
//! does not answer, no peers, a disk filling up.
//!
//! Instead of repeating the same warning on every check, an incident is logged
//! once when it opens, again only when its evidence changes or as a periodic
//! reminder while it lasts, and once more when it resolves. Every line carries
//! the incident number and its state (`opened`, `updated`, `ongoing`,
//! `resolved`), so an operator can follow one problem from start to end:
//!
//! ```text
//! WARN  engine  incident #1 opened: the execution client does not answer  code=W-EL-001 ...
//! INFO  engine  incident #1 resolved: the execution client answers again  duration_secs=95 ...
//! ```
//!
//! The tracker does its own repeat suppression, so its events bypass console
//! coalescing. Codes starting with `E-` are logged at ERROR, the rest at WARN;
//! resolutions are INFO. The badge comes from the code's catalog entry.
//!
//! An incident that opens while others are open records them as its
//! `upstream_incidents` (`INC-<id>:<code>`), on its `opened` line and in the
//! node state, so a reader can see which problem may have caused which. Each
//! newly opened incident also asks the flight recorder for a dump.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::{
    explain::lookup_code,
    flight_recorder,
    state::{IncidentsState, OpenIncidentSnapshot, ResolvedIncidentSnapshot},
    widgets::format_utc_rfc3339,
};

/// How long an unchanged incident stays quiet before a reminder is logged.
pub const DEFAULT_REMINDER_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Resolved incidents [`IncidentTracker::snapshot_incidents`] reports, newest last.
pub const RECENT_RESOLVED_CAPACITY: usize = 5;
/// Lines decided but not logged yet that the tracker holds at most: a
/// subscriber that stalls while the writer logs a line cannot make the queue
/// grow without bound. A line past it is dropped and counted
/// ([`IncidentTracker::dropped_emissions`]); the reporter is never blocked.
pub const MAX_PENDING_EMISSIONS: usize = 256;

/// Identifies one incident: a diagnostic code and what it is about (the
/// Engine API endpoint, the datadir volume, ...). A code can be open for several
/// scopes at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IncidentKey {
    pub code: &'static str,
    pub scope: &'static str,
}

/// What [`IncidentTracker::open_or_update`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentAction {
    /// A new incident was opened and logged.
    Opened(u64),
    /// The incident was already open and its evidence changed; logged.
    Updated(u64),
    /// The incident was already open with the same evidence for a reminder
    /// interval; a reminder was logged.
    Reminded(u64),
    /// The incident was already open with the same evidence; nothing logged.
    Suppressed(u64),
}

impl IncidentAction {
    /// The incident number.
    pub fn id(self) -> u64 {
        match self {
            IncidentAction::Opened(id)
            | IncidentAction::Updated(id)
            | IncidentAction::Reminded(id)
            | IncidentAction::Suppressed(id) => id,
        }
    }
}

struct ActiveIncident {
    id: u64,
    opened_at: Instant,
    /// Wall-clock time of the opening, for the node state.
    opened_at_wall: SystemTime,
    last_emitted: Instant,
    evidence_key: String,
    /// The latest summary reported for it.
    summary: String,
    /// The incidents open when it opened, as `INC-<id>:<code>`, by number.
    upstream_incidents: Vec<String>,
}

#[derive(Default)]
struct TrackerState {
    active: HashMap<IncidentKey, ActiveIncident>,
    /// Incidents opened so far, per code, for the daily digest.
    opened_by_code: BTreeMap<&'static str, u64>,
    /// The last [`RECENT_RESOLVED_CAPACITY`] resolutions, oldest first.
    recent_resolved: VecDeque<ResolvedIncidentSnapshot>,
    /// Lines decided but not logged yet, in the order of their transitions;
    /// at most [`MAX_PENDING_EMISSIONS`].
    pending: VecDeque<Emission>,
    /// Lines dropped because `pending` was full.
    dropped_emissions: u64,
    /// Whether a reporter is writing the queued lines: there is one writer
    /// at a time, and it writes every line queued until the queue is empty.
    draining: bool,
}

/// Open incidents, shared by every part of the node that reports one.
///
/// Decisions are taken under the state lock, which queues the line to log;
/// the line is written after that lock is released, so a slow console never
/// blocks a reporter that only checks an incident. One reporter at a time
/// writes the queue, in order, so lines follow the transitions even when two
/// threads race (an open on one, its resolution on another). No lock is held
/// while a line is logged, so a subscriber that reports an incident from
/// inside that logging call never waits on the tracker: its line is queued
/// and written by the writer already running.
pub struct IncidentTracker {
    state: Mutex<TrackerState>,
    next_id: AtomicU64,
    reminder_interval: Duration,
    /// Asks for an opening's dump: [`flight_recorder::trigger_on_incident_opened`],
    /// replaced in tests to see when the writer asks.
    on_opened: fn(u64, &'static str, &str) -> bool,
}

/// A line to log once the state lock is released. It owns its text because
/// whichever reporter drains the queue writes it.
struct Emission {
    code: &'static str,
    id: u64,
    kind: EmissionKind,
    /// The summary, or the resolution for [`EmissionKind::Resolved`].
    message: String,
    hint: String,
    /// For an opening: the incidents already open, comma-separated; empty
    /// for none and for every other line.
    upstream_incidents: String,
}

enum EmissionKind {
    Opened,
    Updated { open_secs: u64 },
    Ongoing { open_secs: u64 },
    Resolved { duration_secs: u64 },
}

impl Default for IncidentTracker {
    fn default() -> Self {
        Self::new(DEFAULT_REMINDER_INTERVAL)
    }
}

impl IncidentTracker {
    /// A tracker whose incident numbers start at 1.
    pub fn new(reminder_interval: Duration) -> Self {
        Self {
            state: Mutex::new(TrackerState::default()),
            next_id: AtomicU64::new(1),
            reminder_interval,
            on_opened: flight_recorder::trigger_on_incident_opened,
        }
    }

    /// The node-wide tracker, so incident numbers are unique across subsystems
    /// and the status snapshot can count every open incident.
    pub fn global() -> &'static IncidentTracker {
        static GLOBAL: OnceLock<IncidentTracker> = OnceLock::new();
        GLOBAL.get_or_init(IncidentTracker::default)
    }

    fn lock(&self) -> MutexGuard<'_, TrackerState> {
        // The state stays consistent even if a holder panicked: every update is
        // a single insert, remove or field store.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Writes the queued lines in order. Every reporter that queues a line calls
    /// this afterwards, so no line is left behind: when a writer is already
    /// running (on another thread, or further up this one's stack, in a
    /// subscriber logging one of its lines), it writes this reporter's line
    /// too and this returns at once. The writer takes a line under the state
    /// lock, logs it with no lock held, and stops only when it finds the
    /// queue empty, under the same lock that clears its flag, so a line queued
    /// meanwhile is never stranded. A panic while logging clears the flag too.
    fn drain(&self) {
        {
            let mut state = self.lock();
            if state.draining {
                return;
            }
            state.draining = true;
        }
        /// Clears the writer's flag if logging a line panics.
        struct Draining<'a> {
            tracker: &'a IncidentTracker,
            armed: bool,
        }
        impl Drop for Draining<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.tracker.lock().draining = false;
                }
            }
        }
        let mut guard = Draining {
            tracker: self,
            armed: true,
        };
        loop {
            let next = {
                let mut state = self.lock();
                let next = state.pending.pop_front();
                if next.is_none() {
                    state.draining = false;
                    guard.armed = false;
                }
                next
            };
            match next {
                Some(emission) => {
                    // An opening asks the flight recorder for a dump right
                    // after its `opened` line is logged, by this writer, so
                    // the dump always holds that line, whichever reporter
                    // opened the incident.
                    let opened = matches!(emission.kind, EmissionKind::Opened)
                        .then(|| (emission.id, emission.code, emission.message.clone()));
                    emission.emit();
                    if let Some((id, code, summary)) = opened {
                        (self.on_opened)(id, code, &summary);
                    }
                }
                None => return,
            }
        }
    }

    /// Queues `emission`, or drops it, counting the drop, when
    /// [`MAX_PENDING_EMISSIONS`] lines already wait. An opening's dump is
    /// asked for by the writer with its line, so a dropped opening asks for
    /// none.
    fn queue(state: &mut TrackerState, emission: Emission) {
        if state.pending.len() >= MAX_PENDING_EMISSIONS {
            state.dropped_emissions += 1;
            return;
        }
        state.pending.push_back(emission);
    }

    /// Lines dropped because [`MAX_PENDING_EMISSIONS`] were already waiting.
    pub fn dropped_emissions(&self) -> u64 {
        self.lock().dropped_emissions
    }

    /// Opens the incident, or refreshes it when already open.
    ///
    /// `evidence_key` identifies what is observed (for example the health
    /// level of the disk); a change is logged as an update. `summary` is the
    /// human description and `hint` the action to take.
    pub fn open_or_update(
        &self,
        code: &'static str,
        scope: &'static str,
        evidence_key: &str,
        summary: &str,
        hint: &str,
    ) -> IncidentAction {
        self.open_or_update_at(Instant::now(), code, scope, evidence_key, summary, hint)
    }

    /// [`Self::open_or_update`] at a given instant, for deterministic tests.
    pub fn open_or_update_at(
        &self,
        now: Instant,
        code: &'static str,
        scope: &'static str,
        evidence_key: &str,
        summary: &str,
        hint: &str,
    ) -> IncidentAction {
        let key = IncidentKey { code, scope };
        let action = {
            let mut state = self.lock();
            let (action, kind) = match state.active.get_mut(&key) {
                Some(incident) => {
                    if incident.summary != summary {
                        incident.summary = summary.to_string();
                    }
                    let open_secs = now.saturating_duration_since(incident.opened_at).as_secs();
                    if incident.evidence_key != evidence_key {
                        incident.evidence_key = evidence_key.to_string();
                        incident.last_emitted = now;
                        (
                            IncidentAction::Updated(incident.id),
                            Some(EmissionKind::Updated { open_secs }),
                        )
                    } else if now.saturating_duration_since(incident.last_emitted)
                        >= self.reminder_interval
                    {
                        incident.last_emitted = now;
                        (
                            IncidentAction::Reminded(incident.id),
                            Some(EmissionKind::Ongoing { open_secs }),
                        )
                    } else {
                        (IncidentAction::Suppressed(incident.id), None)
                    }
                }
                None => {
                    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let mut upstream: Vec<(u64, &'static str)> = state
                        .active
                        .iter()
                        .map(|(other, incident)| (incident.id, other.code))
                        .collect();
                    upstream.sort_unstable();
                    let upstream_incidents = upstream
                        .into_iter()
                        .map(|(id, code)| format!("INC-{id}:{code}"))
                        .collect();
                    state.active.insert(
                        key,
                        ActiveIncident {
                            id,
                            opened_at: now,
                            opened_at_wall: SystemTime::now(),
                            last_emitted: now,
                            evidence_key: evidence_key.to_string(),
                            summary: summary.to_string(),
                            upstream_incidents,
                        },
                    );
                    *state.opened_by_code.entry(code).or_insert(0) += 1;
                    (IncidentAction::Opened(id), Some(EmissionKind::Opened))
                }
            };
            let Some(kind) = kind else {
                return action;
            };
            let upstream_incidents = match (&kind, state.active.get(&key)) {
                (EmissionKind::Opened, Some(incident)) => incident.upstream_incidents.join(","),
                _ => String::new(),
            };
            let emission = Emission {
                code,
                id: action.id(),
                kind,
                message: summary.to_string(),
                hint: hint.to_string(),
                upstream_incidents,
            };
            // A line the full queue drops is counted and never logged. Its
            // dump goes with it: an opening's dump is asked for only by the
            // writer, right after the `opened` line ([`Self::drain`]), so no
            // dump is ever taken for an opening whose line is never written.
            Self::queue(&mut state, emission);
            action
        };
        self.drain();
        action
    }

    /// Resolves the incident if it is open, logging how long it lasted.
    /// Returns its number and duration, or `None` when it was not open.
    pub fn resolve(
        &self,
        code: &'static str,
        scope: &'static str,
        resolution: &str,
    ) -> Option<(u64, Duration)> {
        self.resolve_at(Instant::now(), code, scope, resolution)
    }

    /// [`Self::resolve`] at a given instant, for deterministic tests.
    pub fn resolve_at(
        &self,
        now: Instant,
        code: &'static str,
        scope: &'static str,
        resolution: &str,
    ) -> Option<(u64, Duration)> {
        let (id, elapsed) = {
            let mut state = self.lock();
            let incident = state.active.remove(&IncidentKey { code, scope })?;
            let elapsed = now.saturating_duration_since(incident.opened_at);
            // The wall-clock end follows from the monotonic duration, so the
            // two times always agree with it.
            let resolved_at_wall = incident
                .opened_at_wall
                .checked_add(elapsed)
                .unwrap_or(incident.opened_at_wall);
            state.recent_resolved.push_back(ResolvedIncidentSnapshot {
                id: incident.id,
                code: code.to_string(),
                scope: scope.to_string(),
                summary: incident.summary,
                resolution: resolution.to_string(),
                opened_at: format_utc_rfc3339(incident.opened_at_wall),
                resolved_at: format_utc_rfc3339(resolved_at_wall),
                duration_secs: elapsed.as_secs(),
            });
            while state.recent_resolved.len() > RECENT_RESOLVED_CAPACITY {
                state.recent_resolved.pop_front();
            }
            let emission = Emission {
                code,
                id: incident.id,
                kind: EmissionKind::Resolved {
                    duration_secs: elapsed.as_secs(),
                },
                message: resolution.to_string(),
                hint: String::new(),
                upstream_incidents: String::new(),
            };
            Self::queue(&mut state, emission);
            (incident.id, elapsed)
        };
        self.drain();
        Some((id, elapsed))
    }

    /// Number of open incidents.
    pub fn active_count(&self) -> usize {
        self.lock().active.len()
    }

    /// Whether the incident is open.
    pub fn is_active(&self, code: &'static str, scope: &'static str) -> bool {
        self.lock()
            .active
            .contains_key(&IncidentKey { code, scope })
    }

    /// Incidents opened since the tracker was created, per code.
    pub fn opened_counts(&self) -> BTreeMap<&'static str, u64> {
        self.lock().opened_by_code.clone()
    }

    /// The open incidents (by number), the last resolved ones and the
    /// openings per code, for the node state.
    pub fn snapshot_incidents(&self) -> IncidentsState {
        self.snapshot_incidents_at(Instant::now())
    }

    /// [`Self::snapshot_incidents`] at a given instant, for deterministic tests.
    pub fn snapshot_incidents_at(&self, now: Instant) -> IncidentsState {
        let state = self.lock();
        let mut open: Vec<OpenIncidentSnapshot> = state
            .active
            .iter()
            .map(|(key, incident)| OpenIncidentSnapshot {
                id: incident.id,
                code: key.code.to_string(),
                scope: key.scope.to_string(),
                summary: incident.summary.clone(),
                opened_at: format_utc_rfc3339(incident.opened_at_wall),
                open_secs: now.saturating_duration_since(incident.opened_at).as_secs(),
                upstream_incidents: incident.upstream_incidents.clone(),
            })
            .collect();
        open.sort_by_key(|incident| incident.id);
        IncidentsState {
            open,
            recent_resolved: state.recent_resolved.iter().cloned().collect(),
            opened_counts_by_code: state
                .opened_by_code
                .iter()
                .map(|(code, count)| (code.to_string(), *count))
                .collect(),
        }
    }
}

/// Badge for a code, from its catalog entry.
fn component_of(code: &str) -> &'static str {
    lookup_code(code).map_or("node", |entry| entry.subsystem)
}

impl Emission {
    fn emit(self) {
        let Emission {
            code,
            id,
            kind,
            message,
            hint,
            upstream_incidents,
        } = self;
        let component = component_of(code);
        let is_error = code.starts_with("E-");
        // Absent from the line when there are none.
        let upstream_incidents =
            Some(upstream_incidents.as_str()).filter(|upstream| !upstream.is_empty());
        // Each arm names its level and state literally: `tracing` needs both at
        // compile time.
        macro_rules! problem {
            ($level:ident, $state:literal, $open_secs:expr) => {
                tracing::$level!(
                    component,
                    code,
                    incident = id,
                    state = $state,
                    open_secs = $open_secs,
                    upstream_incidents,
                    hint,
                    dedup_bypass = true,
                    "incident #{id} {}: {message}",
                    $state
                )
            };
        }
        match (kind, is_error) {
            (EmissionKind::Opened, false) => problem!(warn, "opened", None::<u64>),
            (EmissionKind::Opened, true) => problem!(error, "opened", None::<u64>),
            (EmissionKind::Updated { open_secs }, false) => {
                problem!(warn, "updated", Some(open_secs))
            }
            (EmissionKind::Updated { open_secs }, true) => {
                problem!(error, "updated", Some(open_secs))
            }
            (EmissionKind::Ongoing { open_secs }, false) => {
                problem!(warn, "ongoing", Some(open_secs))
            }
            (EmissionKind::Ongoing { open_secs }, true) => {
                problem!(error, "ongoing", Some(open_secs))
            }
            (EmissionKind::Resolved { duration_secs }, _) => tracing::info!(
                component,
                code,
                incident = id,
                state = "resolved",
                duration_secs,
                dedup_bypass = true,
                "incident #{id} resolved: {message}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn tracker() -> IncidentTracker {
        IncidentTracker::new(5 * MINUTE)
    }

    #[test]
    fn an_incident_goes_through_its_whole_lifecycle() {
        let tracker = tracker();
        let start = Instant::now();
        let open = |at, evidence| {
            tracker.open_or_update_at(at, "W-EL-001", "engine_api", evidence, "silent", "check EL")
        };

        assert_eq!(open(start, "silent"), IncidentAction::Opened(1));
        assert!(tracker.is_active("W-EL-001", "engine_api"));
        assert_eq!(tracker.active_count(), 1);

        // Same evidence inside the reminder interval: nothing is logged.
        assert_eq!(
            open(start + MINUTE, "silent"),
            IncidentAction::Suppressed(1)
        );
        assert_eq!(
            open(start + 4 * MINUTE, "silent"),
            IncidentAction::Suppressed(1)
        );

        // New evidence is logged at once, and restarts the reminder clock.
        assert_eq!(
            open(start + 4 * MINUTE, "worse"),
            IncidentAction::Updated(1)
        );
        assert_eq!(
            open(start + 8 * MINUTE, "worse"),
            IncidentAction::Suppressed(1)
        );

        // A full interval after the last line, a reminder is logged.
        assert_eq!(
            open(start + 9 * MINUTE, "worse"),
            IncidentAction::Reminded(1)
        );
        assert_eq!(
            open(start + 10 * MINUTE, "worse"),
            IncidentAction::Suppressed(1)
        );

        let resolved = tracker.resolve_at(start + 11 * MINUTE, "W-EL-001", "engine_api", "back");
        assert_eq!(resolved, Some((1, 11 * MINUTE)));
        assert!(!tracker.is_active("W-EL-001", "engine_api"));
        assert_eq!(tracker.active_count(), 0);
    }

    #[test]
    fn resolving_a_closed_incident_does_nothing() {
        let tracker = tracker();
        assert_eq!(tracker.resolve("W-P2P-001", "peers", "peers back"), None);
        tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "open ports");
        assert!(
            tracker
                .resolve("W-P2P-001", "peers", "peers back")
                .is_some()
        );
        assert_eq!(tracker.resolve("W-P2P-001", "peers", "peers back"), None);
    }

    #[test]
    fn numbers_are_unique_and_never_reused() {
        let tracker = tracker();
        let first = tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "");
        let second = tracker.open_or_update("W-DISK-001", "datadir", "warn", "low disk", "");
        assert_eq!(
            (first, second),
            (IncidentAction::Opened(1), IncidentAction::Opened(2))
        );

        tracker.resolve("W-P2P-001", "peers", "peers back");
        let reopened = tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "");
        assert_eq!(reopened, IncidentAction::Opened(3));
        assert_eq!(tracker.active_count(), 2);
    }

    #[test]
    fn scopes_are_independent() {
        let tracker = tracker();
        tracker.open_or_update("W-DISK-001", "datadir", "warn", "low disk", "");
        assert!(tracker.is_active("W-DISK-001", "datadir"));
        assert!(!tracker.is_active("W-DISK-001", "logs"));
        assert_eq!(
            tracker.open_or_update("W-DISK-001", "logs", "warn", "low disk", ""),
            IncidentAction::Opened(2)
        );
    }

    #[test]
    fn openings_are_counted_per_code() {
        let tracker = tracker();
        tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "");
        tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "");
        tracker.resolve("W-P2P-001", "peers", "back");
        tracker.open_or_update("W-P2P-001", "peers", "0", "no peers", "");
        tracker.open_or_update("E-STORE-001", "datadir", "crit", "disk full", "");
        let counts = tracker.opened_counts();
        assert_eq!(counts.get("W-P2P-001"), Some(&2));
        assert_eq!(counts.get("E-STORE-001"), Some(&1));
    }

    #[test]
    fn snapshots_list_open_incidents_by_number_and_the_last_resolutions() {
        let tracker = tracker();
        let start = Instant::now();
        tracker.open_or_update_at(start, "W-P2P-001", "peers", "zero", "no peers", "");
        tracker.open_or_update_at(start, "W-DISK-001", "datadir", "warn", "disk 96%", "");
        tracker.open_or_update_at(start, "W-SYNC-001", "range_sync", "stall", "stalled", "");
        // A changed summary replaces the reported one, even without new evidence.
        tracker.open_or_update_at(
            start + MINUTE,
            "W-DISK-001",
            "datadir",
            "warn",
            "disk 97%",
            "",
        );

        let snapshot = tracker.snapshot_incidents_at(start + 2 * MINUTE);
        let ids: Vec<u64> = snapshot.open.iter().map(|incident| incident.id).collect();
        assert_eq!(ids, [1, 2, 3]);
        let disk = &snapshot.open[1];
        assert_eq!(
            (
                disk.code.as_str(),
                disk.scope.as_str(),
                disk.summary.as_str()
            ),
            ("W-DISK-001", "datadir", "disk 97%")
        );
        assert_eq!(disk.open_secs, 120);
        assert_eq!(disk.opened_at.len(), 24);
        assert!(snapshot.recent_resolved.is_empty());
        assert_eq!(snapshot.opened_counts_by_code.get("W-P2P-001"), Some(&1));

        tracker.resolve_at(start + 3 * MINUTE, "W-DISK-001", "datadir", "disk 80%");
        let snapshot = tracker.snapshot_incidents_at(start + 3 * MINUTE);
        assert_eq!(snapshot.open.len(), 2);
        let resolved = &snapshot.recent_resolved[0];
        assert_eq!(resolved.id, 2);
        assert_eq!(resolved.summary, "disk 97%");
        assert_eq!(resolved.resolution, "disk 80%");
        assert_eq!(resolved.duration_secs, 180);
        assert!(resolved.resolved_at > resolved.opened_at);
    }

    #[test]
    fn only_the_last_five_resolutions_are_kept() {
        let tracker = tracker();
        for _ in 0..7 {
            tracker.open_or_update("W-P2P-001", "peers", "zero", "no peers", "");
            tracker.resolve("W-P2P-001", "peers", "peers back");
        }
        let snapshot = tracker.snapshot_incidents();
        let ids: Vec<u64> = snapshot
            .recent_resolved
            .iter()
            .map(|incident| incident.id)
            .collect();
        assert_eq!(ids, [3, 4, 5, 6, 7]);
        assert!(snapshot.open.is_empty());
        assert_eq!(snapshot.opened_counts_by_code.get("W-P2P-001"), Some(&7));
    }

    #[test]
    fn a_new_incident_records_the_ones_already_open_as_upstream() {
        let tracker = tracker();
        let start = Instant::now();
        tracker.open_or_update_at(start, "W-P2P-001", "peers", "zero", "no peers", "");
        tracker.open_or_update_at(start, "W-EL-001", "engine_api", "silent", "no EL", "");
        tracker.open_or_update_at(start, "W-SYNC-001", "range_sync", "stall", "stalled", "");
        // An update of an open incident changes nothing upstream.
        tracker.open_or_update_at(start, "W-P2P-001", "peers", "one", "1 peer", "");

        let snapshot = tracker.snapshot_incidents_at(start);
        let upstream: Vec<&[String]> = snapshot
            .open
            .iter()
            .map(|incident| incident.upstream_incidents.as_slice())
            .collect();
        assert_eq!(
            upstream,
            [
                &[][..],
                &["INC-1:W-P2P-001".to_string()][..],
                &["INC-1:W-P2P-001".to_string(), "INC-2:W-EL-001".to_string()][..],
            ]
        );
        // `node_state.json` leaves the list out when it is empty.
        let json = serde_json::to_value(&snapshot.open).unwrap();
        assert!(json[0].get("upstream_incidents").is_none(), "{json}");
        assert_eq!(json[1]["upstream_incidents"][0], "INC-1:W-P2P-001");

        // Resolved incidents are no longer upstream of new ones.
        tracker.resolve_at(start, "W-P2P-001", "peers", "back");
        tracker.open_or_update_at(start, "W-DISK-001", "datadir", "warn", "disk 96%", "");
        let snapshot = tracker.snapshot_incidents_at(start);
        let disk = snapshot
            .open
            .iter()
            .find(|incident| incident.code == "W-DISK-001")
            .unwrap();
        assert_eq!(
            disk.upstream_incidents,
            ["INC-2:W-EL-001", "INC-3:W-SYNC-001"]
        );
    }

    #[test]
    fn the_badge_comes_from_the_catalog() {
        assert_eq!(component_of("W-EL-001"), "engine");
        assert_eq!(component_of("W-P2P-001"), "p2p");
        assert_eq!(component_of("E-STORE-001"), "store");
        assert_eq!(component_of("W-NOPE-999"), "node");
    }

    /// What the writer did, in order: `line:<state>:<id>` for each logged
    /// line, `dump:<id>` for each opening's dump request.
    static ORDER: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn record_dump(id: u64, _code: &'static str, _summary: &str) -> bool {
        ORDER.lock().unwrap().push(format!("dump:{id}"));
        true
    }

    /// Records each incident line; blocks on incident 1's `opened` line
    /// until released, so a second reporter runs while the first writes.
    struct Recorder {
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Recorder {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            #[derive(Default)]
            struct Fields(Option<String>, Option<u64>);
            impl tracing::field::Visit for Fields {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "state" {
                        self.0 = Some(value.to_string());
                    }
                }
                fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                    if field.name() == "incident" {
                        self.1 = Some(value);
                    }
                }
                fn record_debug(
                    &mut self,
                    _field: &tracing::field::Field,
                    _value: &dyn std::fmt::Debug,
                ) {
                }
            }
            let mut fields = Fields::default();
            event.record(&mut fields);
            let (Some(state), Some(id)) = (fields.0, fields.1) else {
                return;
            };
            if state == "opened" && id == 1 {
                self.entered.send(()).unwrap();
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
            ORDER.lock().unwrap().push(format!("line:{state}:{id}"));
        }
    }

    #[test]
    fn the_writer_asks_for_each_opening_dump_right_after_its_opened_line() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let mut tracker = tracker();
        tracker.on_opened = record_dump;
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let dispatch =
            tracing::Dispatch::new(tracing_subscriber::Registry::default().with(Recorder {
                entered: entered_tx,
                release: std::sync::Mutex::new(release_rx),
            }));
        ORDER.lock().unwrap().clear();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    tracker.open_or_update("W-EL-001", "engine_api", "silent", "silent", "")
                })
            });
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            // A second reporter opens another incident while the first one's
            // `opened` line is being written: it returns at once, and its
            // dump is not asked for before its own line is logged.
            let second = tracing::dispatcher::with_default(&dispatch, || {
                tracker.open_or_update("W-P2P-001", "peers", "zero", "no peers", "")
            });
            assert_eq!(second, IncidentAction::Opened(2));
            assert!(
                ORDER.lock().unwrap().is_empty(),
                "{:?}",
                ORDER.lock().unwrap()
            );
            release_tx.send(()).unwrap();
            assert_eq!(first.join().unwrap(), IncidentAction::Opened(1));
        });
        assert_eq!(
            *ORDER.lock().unwrap(),
            ["line:opened:1", "dump:1", "line:opened:2", "dump:2"]
        );
    }

    /// The dump requests of the overflow test below, apart from [`ORDER`],
    /// which another test clears while it runs.
    static OVERFLOW_DUMPS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

    fn record_overflow_dump(id: u64, _code: &'static str, _summary: &str) -> bool {
        OVERFLOW_DUMPS.lock().unwrap().push(id);
        true
    }

    /// An opening the full queue drops is never logged, and asks for no
    /// dump either: a dump is always taken right after its own `opened`
    /// line, never for one that is not written.
    #[test]
    fn an_opening_the_full_queue_drops_asks_for_no_dump() {
        let mut tracker = tracker();
        tracker.on_opened = record_overflow_dump;
        // A writer is running elsewhere: every line waits in the queue.
        tracker.lock().draining = true;
        let start = Instant::now();
        for index in 0..MAX_PENDING_EMISSIONS {
            let evidence = format!("evidence {index}");
            tracker.open_or_update_at(start, "W-EL-001", "engine_api", &evidence, "silent", "");
        }
        assert_eq!(tracker.lock().pending.len(), MAX_PENDING_EMISSIONS);
        // The queue is full: this opening's line is dropped.
        let dropped =
            tracker.open_or_update_at(start, "W-P2P-001", "peers", "zero", "no peers", "");
        let IncidentAction::Opened(dropped_id) = dropped else {
            panic!("{dropped:?}");
        };
        assert_eq!(tracker.dropped_emissions(), 1);
        assert!(OVERFLOW_DUMPS.lock().unwrap().is_empty(), "no orphan dump");
        // The writer comes back: the queued opening gets its dump right
        // after its line, the dropped one neither a line nor a dump.
        tracker.lock().draining = false;
        tracker.drain();
        let dumps = OVERFLOW_DUMPS.lock().unwrap().clone();
        assert_eq!(dumps, [1], "only the opening whose line was written");
        assert!(!dumps.contains(&dropped_id));
    }

    #[test]
    fn a_stalled_writer_never_lets_the_queue_grow_past_its_bound() {
        let tracker = tracker();
        // A writer is running (further up this thread's stack, say): every
        // line is queued and none is written meanwhile.
        tracker.lock().draining = true;
        let start = Instant::now();
        let extra = 10;
        for index in 0..MAX_PENDING_EMISSIONS + extra {
            let evidence = format!("evidence {index}");
            tracker.open_or_update_at(start, "W-EL-001", "engine_api", &evidence, "silent", "");
        }
        assert_eq!(tracker.lock().pending.len(), MAX_PENDING_EMISSIONS);
        assert_eq!(tracker.dropped_emissions(), extra as u64);
        // The writer comes back and writes what was kept, oldest first.
        tracker.lock().draining = false;
        tracker.drain();
        assert!(tracker.lock().pending.is_empty());
    }
}
