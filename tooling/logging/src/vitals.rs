//! Building blocks for the node's periodic vitals: a one-minute latency
//! window, the per-UTC-day digest, and the on-demand status signal
//! (`Ctrl+T` on macOS and the BSDs, `kill -USR1 <pid>` everywhere on Unix).

use std::{
    collections::BTreeMap,
    io,
    sync::{
        Once,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    observe::{ReorgDepth, ReorgTally},
    widgets::{UtcDateTime, render_sparkline},
};

/// Slots in a [`LatencyWindow`].
pub const LATENCY_SLOTS: usize = 16;
/// Width of one slot: sixteen of them cover one minute.
pub const LATENCY_SLOT: Duration = Duration::from_millis(3_750);
/// Durations one slot keeps for percentiles. A busier slot keeps its latest
/// ones; its average still counts every duration.
pub const LATENCY_SLOT_DURATIONS: usize = 64;

#[derive(Clone, Debug)]
struct Slot {
    /// Absolute slot number since the window's origin.
    index: u64,
    sum_ms: f64,
    count: u32,
    /// The latest durations, at most [`LATENCY_SLOT_DURATIONS`], kept as a ring.
    durations: Vec<f64>,
}

/// How many durations the window holds, their average and their percentiles
/// (nearest rank). Everything is `None` while the window is empty.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LatencySummary {
    /// Durations recorded in the window, including ones a busy slot dropped.
    pub samples: usize,
    pub avg_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
}

/// The nearest-rank `percentile` of ascending `sorted` values.
fn nearest_rank(sorted: &[f64], percentile: f64) -> Option<f64> {
    let len = sorted.len();
    if len == 0 || !percentile.is_finite() {
        return None;
    }
    let rank = (percentile.clamp(0.0, 100.0) / 100.0 * len as f64).ceil() as usize;
    sorted.get(rank.clamp(1, len) - 1).copied()
}

/// Block durations of the last minute in fixed time slots. A slot without a
/// sample stays missing: it is shown as a gap, never as zero.
#[derive(Clone, Debug)]
pub struct LatencyWindow {
    origin: Instant,
    slot: Duration,
    slots: Vec<Option<Slot>>,
}

impl LatencyWindow {
    /// [`LATENCY_SLOTS`] slots of [`LATENCY_SLOT`], starting at `origin`.
    pub fn new(origin: Instant) -> Self {
        Self::with_slots(origin, LATENCY_SLOTS, LATENCY_SLOT)
    }

    pub fn with_slots(origin: Instant, slots: usize, slot: Duration) -> Self {
        Self {
            origin,
            slot: slot.max(Duration::from_millis(1)),
            slots: vec![None; slots.max(1)],
        }
    }

    fn slot_index(&self, at: Instant) -> u64 {
        let elapsed = at.saturating_duration_since(self.origin).as_nanos();
        (elapsed / self.slot.as_nanos()) as u64
    }

    /// Adds a duration measured at `at`. Negative and non-finite values are
    /// ignored.
    pub fn record(&mut self, at: Instant, millis: f64) {
        if !millis.is_finite() || millis < 0.0 {
            return;
        }
        let index = self.slot_index(at);
        let position = (index % self.slots.len() as u64) as usize;
        match &mut self.slots[position] {
            Some(slot) if slot.index == index => {
                if slot.durations.len() < LATENCY_SLOT_DURATIONS {
                    slot.durations.push(millis);
                } else {
                    // Overwrites the oldest kept duration.
                    slot.durations[slot.count as usize % LATENCY_SLOT_DURATIONS] = millis;
                }
                slot.sum_ms += millis;
                slot.count = slot.count.saturating_add(1);
            }
            // A slot of an older minute: reused, keeping its allocation.
            Some(slot) => {
                slot.index = index;
                slot.sum_ms = millis;
                slot.count = 1;
                slot.durations.clear();
                slot.durations.push(millis);
            }
            entry @ None => {
                *entry = Some(Slot {
                    index,
                    sum_ms: millis,
                    count: 1,
                    durations: vec![millis],
                })
            }
        }
    }

    /// The slots of the minute ending with the slot holding `now`.
    fn live_slots(&self, now: Instant) -> impl Iterator<Item = &Slot> {
        let current = self.slot_index(now);
        let len = self.slots.len() as u64;
        (0..len).filter_map(move |offset| self.slot_at((current + offset + 1).checked_sub(len)?))
    }

    /// The kept durations of the window, ascending.
    fn sorted_durations(&self, now: Instant) -> Vec<f64> {
        let mut durations: Vec<f64> = self
            .live_slots(now)
            .flat_map(|slot| slot.durations.iter().copied())
            .collect();
        durations.sort_by(f64::total_cmp);
        durations
    }

    /// The nearest-rank `percentile` (0 to 100) of the window's durations, or
    /// `None` when it is empty.
    pub fn percentile_ms(&self, now: Instant, percentile: f64) -> Option<f64> {
        nearest_rank(&self.sorted_durations(now), percentile)
    }

    /// The median of the window's durations (see [`Self::percentile_ms`]).
    pub fn p50_ms(&self, now: Instant) -> Option<f64> {
        self.percentile_ms(now, 50.0)
    }

    /// The 95th percentile of the window's durations.
    pub fn p95_ms(&self, now: Instant) -> Option<f64> {
        self.percentile_ms(now, 95.0)
    }

    /// The 99th percentile of the window's durations.
    pub fn p99_ms(&self, now: Instant) -> Option<f64> {
        self.percentile_ms(now, 99.0)
    }

    /// Count, average and p50/p95/p99 of the window's durations, sorting them
    /// once.
    pub fn summary(&self, now: Instant) -> LatencySummary {
        let (sum, count) = self
            .live_slots(now)
            .fold((0.0, 0usize), |(sum, count), slot| {
                (sum + slot.sum_ms, count + slot.count as usize)
            });
        let sorted = self.sorted_durations(now);
        LatencySummary {
            samples: count,
            avg_ms: (count > 0).then_some(sum / count as f64),
            p50_ms: nearest_rank(&sorted, 50.0),
            p95_ms: nearest_rank(&sorted, 95.0),
            p99_ms: nearest_rank(&sorted, 99.0),
        }
    }

    /// Slot of `index` if it holds samples of that slot, not older ones.
    fn slot_at(&self, index: u64) -> Option<&Slot> {
        let position = (index % self.slots.len() as u64) as usize;
        self.slots[position]
            .as_ref()
            .filter(|slot| slot.index == index)
    }

    /// Average per slot, oldest first, ending with the slot holding `now`.
    pub fn samples(&self, now: Instant) -> Vec<Option<f64>> {
        let current = self.slot_index(now);
        let len = self.slots.len() as u64;
        (0..len)
            .map(|offset| {
                let index = (current + offset + 1).checked_sub(len)?;
                self.slot_at(index)
                    .map(|slot| slot.sum_ms / f64::from(slot.count))
            })
            .collect()
    }

    /// Average of every duration in the window, or `None` when it is empty.
    pub fn average_ms(&self, now: Instant) -> Option<f64> {
        let current = self.slot_index(now);
        let len = self.slots.len() as u64;
        let (sum, count) = (0..len)
            .filter_map(|offset| self.slot_at((current + offset + 1).checked_sub(len)?))
            .fold((0.0, 0u32), |(sum, count), slot| {
                (sum + slot.sum_ms, count + slot.count)
            });
        (count > 0).then(|| sum / f64::from(count))
    }

    /// One sparkline cell per slot (see [`render_sparkline`]).
    pub fn render_sparkline(&self, now: Instant, ascii: bool) -> String {
        render_sparkline(&self.samples(now), ascii)
    }
}

/// Most latency samples a digest keeps; beyond it every other one is dropped
/// and sampling slows down, so a full day stays evenly covered.
const DIGEST_LATENCY_CAPACITY: usize = 8_192;

/// Operational counters of one UTC day.
#[derive(Clone, Debug, PartialEq)]
pub struct DailyDigest {
    /// Days since 1970-01-01 (UTC).
    pub day_number: u64,
    pub blocks: u64,
    /// Every reorg of the day, folded: never one dropped.
    pub reorgs: ReorgTally,
    latencies_ms: Vec<f64>,
    /// Every `stride`-th latency is kept.
    stride: u64,
    seen: u64,
    pub peers_min: Option<usize>,
    pub peers_max: Option<usize>,
    /// Available space on the datadir volume at the first reading of the day.
    pub disk_start_bytes: Option<u64>,
    /// Available space at the last reading.
    pub disk_last_bytes: Option<u64>,
    pub warnings_by_code: BTreeMap<String, u64>,
}

/// A finished day, ready to be logged.
#[derive(Clone, Debug, PartialEq)]
pub struct CompletedDigest {
    /// `YYYY-MM-DD`, UTC.
    pub day: String,
    pub blocks: u64,
    pub reorgs: u64,
    /// The deepest reorg of the day as far as it is proven
    /// ([`ReorgTally::deepest`]), and what kind of number that is:
    /// `exact` only when every reorg was measured exactly, `lower_bound` when
    /// any was only bounded or not measured (that one may have gone deeper),
    /// `unknown` when none was measured, never a made-up 0. Both `None` on a
    /// day without reorgs.
    pub max_reorg_depth: Option<u64>,
    pub max_reorg_depth_kind: Option<&'static str>,
    /// Reorgs whose depth was not measured at all.
    pub unknown_depth_reorgs: u64,
    pub import_p50_ms: Option<f64>,
    pub import_p99_ms: Option<f64>,
    pub peers_min: Option<usize>,
    pub peers_max: Option<usize>,
    /// Space the day consumed on the datadir volume; negative when it freed some.
    pub disk_growth_bytes: Option<i64>,
    /// `W-P2P-001:2,W-EL-001:1`, or empty.
    pub warnings: String,
}

impl DailyDigest {
    /// An empty digest for the UTC day holding `now`.
    pub fn new(now: SystemTime) -> Self {
        Self::for_day(UtcDateTime::day_number(now))
    }

    fn for_day(day_number: u64) -> Self {
        Self {
            day_number,
            blocks: 0,
            reorgs: ReorgTally::default(),
            latencies_ms: Vec::new(),
            stride: 1,
            seen: 0,
            peers_min: None,
            peers_max: None,
            disk_start_bytes: None,
            disk_last_bytes: None,
            warnings_by_code: BTreeMap::new(),
        }
    }

    pub fn record_blocks(&mut self, count: u64) {
        self.blocks = self.blocks.saturating_add(count);
    }

    pub fn record_latency(&mut self, millis: f64) {
        if !millis.is_finite() || millis < 0.0 {
            return;
        }
        let keep = self.seen.is_multiple_of(self.stride);
        self.seen += 1;
        if !keep {
            return;
        }
        if self.latencies_ms.len() >= DIGEST_LATENCY_CAPACITY {
            let mut position = 0;
            self.latencies_ms.retain(|_| {
                position += 1;
                position % 2 == 1
            });
            self.stride = self.stride.saturating_mul(2);
        }
        self.latencies_ms.push(millis);
    }

    /// A reorg, with its depth as far as it was measured.
    pub fn record_reorg(&mut self, depth: ReorgDepth) {
        self.reorgs.record(depth);
    }

    /// Every reorg `tally` folded (what the vitals drain between two ticks).
    pub fn record_reorgs(&mut self, tally: ReorgTally) {
        self.reorgs.merge(tally);
    }

    pub fn record_peers(&mut self, peers: usize) {
        self.peers_min = Some(self.peers_min.map_or(peers, |min| min.min(peers)));
        self.peers_max = Some(self.peers_max.map_or(peers, |max| max.max(peers)));
    }

    /// Records the available space of the datadir volume.
    pub fn record_disk(&mut self, available_bytes: u64) {
        self.disk_start_bytes.get_or_insert(available_bytes);
        self.disk_last_bytes = Some(available_bytes);
    }

    pub fn record_warning(&mut self, code: &str, count: u64) {
        *self.warnings_by_code.entry(code.to_string()).or_insert(0) += count;
    }

    /// When `now` falls on another UTC day, returns the finished digest and
    /// starts a new one. The new day starts its disk reading from the last one.
    pub fn rollover_if_needed(&mut self, now: SystemTime) -> Option<CompletedDigest> {
        let today = UtcDateTime::day_number(now);
        if today == self.day_number {
            return None;
        }
        let mut finished = std::mem::replace(self, Self::for_day(today));
        if let Some(last) = finished.disk_last_bytes {
            self.record_disk(last);
        }
        Some(finished.complete())
    }

    fn complete(&mut self) -> CompletedDigest {
        self.latencies_ms.sort_by(f64::total_cmp);
        let date = UtcDateTime::from_system_time(
            UNIX_EPOCH + Duration::from_secs(self.day_number.saturating_mul(86_400)),
        );
        let warnings = self
            .warnings_by_code
            .iter()
            .map(|(code, count)| format!("{code}:{count}"))
            .collect::<Vec<_>>()
            .join(",");
        CompletedDigest {
            day: format!("{:04}-{:02}-{:02}", date.year, date.month, date.day),
            blocks: self.blocks,
            reorgs: self.reorgs.count,
            max_reorg_depth: self.reorgs.deepest_parts().0,
            max_reorg_depth_kind: self.reorgs.deepest_parts().1,
            unknown_depth_reorgs: self.reorgs.unknown,
            import_p50_ms: percentile(&self.latencies_ms, 50.0),
            import_p99_ms: percentile(&self.latencies_ms, 99.0),
            peers_min: self.peers_min,
            peers_max: self.peers_max,
            disk_growth_bytes: self
                .disk_start_bytes
                .zip(self.disk_last_bytes)
                .map(|(start, last)| disk_growth(start, last)),
            warnings,
        }
    }
}

/// Space consumed between two readings of the available bytes (`start`
/// then `last`), negative when space was freed: computed wide and clamped to
/// `i64`, so no reading, however large, wraps it into the wrong sign.
fn disk_growth(start: u64, last: u64) -> i64 {
    (i128::from(start) - i128::from(last)).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Nearest-rank percentile of sorted samples.
fn percentile(sorted: &[f64], pct: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (pct / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.clamp(1, sorted.len()) - 1).copied()
}

impl CompletedDigest {
    /// Logs the digest as one INFO line.
    pub fn emit(&self) {
        tracing::info!(
            component = "node",
            day = %self.day,
            blocks = self.blocks,
            reorgs = self.reorgs,
            max_reorg_depth = self.max_reorg_depth,
            max_reorg_depth_kind = self.max_reorg_depth_kind,
            unknown_depth_reorgs = (self.unknown_depth_reorgs > 0).then_some(self.unknown_depth_reorgs),
            import_p50_ms = self.import_p50_ms,
            import_p99_ms = self.import_p99_ms,
            peers_min = self.peers_min.map(|peers| peers as u64),
            peers_max = self.peers_max.map(|peers| peers as u64),
            disk_growth_bytes = self.disk_growth_bytes,
            warnings = (!self.warnings.is_empty()).then_some(self.warnings.as_str()),
            "daily digest for {} (UTC)",
            self.day
        );
    }
}

static STATUS_REQUESTED: AtomicBool = AtomicBool::new(false);
static STATUS_SIGNAL_INSTALLED: Once = Once::new();

/// Signals that request a status snapshot: `SIGUSR1`, plus `SIGINFO` (sent by
/// `Ctrl+T`) where the platform has it.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const STATUS_SIGNALS: &[libc::c_int] = &[libc::SIGUSR1, libc::SIGINFO];
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const STATUS_SIGNALS: &[libc::c_int] = &[libc::SIGUSR1];

/// Makes `SIGUSR1` (and `SIGINFO`, sent by `Ctrl+T`, where it exists) request
/// a status snapshot instead of terminating the process. The handler only sets
/// a flag; poll it with [`take_status_request`]. Idempotent. Registration goes
/// through the same registry tokio uses, so other handlers keep working.
pub fn install_status_signal_handler() -> io::Result<()> {
    let mut result = Ok(());
    #[cfg(unix)]
    STATUS_SIGNAL_INSTALLED.call_once(|| {
        result = register_flag_signals(STATUS_SIGNALS, &STATUS_REQUESTED);
    });
    #[cfg(not(unix))]
    STATUS_SIGNAL_INSTALLED.call_once(|| {
        result = Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "status signals need Unix",
        ));
    });
    result
}

/// Makes each of `signals` set `flag` instead of its default action, through
/// the same registry tokio uses, so other handlers keep working. Every
/// flag-setting signal handler of the crate (status, flight recorder dump)
/// is registered here. Not idempotent: callers register once.
#[cfg(unix)]
pub(crate) fn register_flag_signals(
    signals: &[libc::c_int],
    flag: &'static AtomicBool,
) -> io::Result<()> {
    for &signal in signals {
        // SAFETY: the action only stores to an atomic, which is
        // async-signal-safe: no allocation, lock or I/O happens in the
        // handler.
        unsafe {
            signal_hook_registry::register(signal, move || {
                flag.store(true, Ordering::Relaxed);
            })
        }?;
    }
    Ok(())
}

/// Whether a status snapshot was requested since the last call.
pub fn take_status_request() -> bool {
    STATUS_REQUESTED.swap(false, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn missing_slots_stay_missing_never_zero() {
        let start = Instant::now();
        let mut window = LatencyWindow::with_slots(start, 4, SECOND);
        assert_eq!(window.samples(start), vec![None; 4]);
        assert_eq!(window.average_ms(start), None);

        window.record(start, 10.0);
        window.record(start + 2 * SECOND, 30.0);
        window.record(start + 2 * SECOND, 50.0);
        let now = start + 3 * SECOND;
        assert_eq!(
            window.samples(now),
            vec![Some(10.0), None, Some(40.0), None]
        );
        assert_eq!(window.average_ms(now), Some(30.0));
        assert_eq!(window.render_sparkline(now, false), "▁·█·");
        assert_eq!(window.render_sparkline(now, true), ". % ");
    }

    #[test]
    fn old_slots_fall_out_of_the_window() {
        let start = Instant::now();
        let mut window = LatencyWindow::with_slots(start, 4, SECOND);
        window.record(start, 10.0);
        window.record(start + SECOND, 20.0);
        // Slot 0 has left a 4-slot window ending at slot 4; slot 1 is oldest.
        let now = start + 4 * SECOND;
        assert_eq!(window.samples(now), vec![Some(20.0), None, None, None]);
        // Far later, slots that were reused positions of old ones read empty.
        let much_later = start + 100 * SECOND;
        assert_eq!(window.samples(much_later), vec![None; 4]);
        assert_eq!(window.average_ms(much_later), None);
        window.record(much_later, 5.0);
        assert_eq!(
            window.samples(much_later),
            vec![None, None, None, Some(5.0)]
        );
    }

    #[test]
    fn percentiles_use_the_nearest_rank_of_the_last_minute() {
        let start = Instant::now();
        let mut window = LatencyWindow::with_slots(start, 4, SECOND);
        assert_eq!(window.summary(start), LatencySummary::default());
        assert_eq!(window.percentile_ms(start, 50.0), None);

        // 1..=100 ms spread over three slots, out of order.
        for millis in (1..=100).rev() {
            let slot = u32::try_from(millis % 3).unwrap();
            window.record(start + slot * SECOND, f64::from(millis));
        }
        let now = start + 3 * SECOND;
        let summary = window.summary(now);
        assert_eq!(summary.samples, 100);
        assert_eq!(summary.avg_ms, Some(50.5));
        assert_eq!(summary.p50_ms, Some(50.0));
        assert_eq!(summary.p95_ms, Some(95.0));
        assert_eq!(summary.p99_ms, Some(99.0));
        assert_eq!(window.p50_ms(now), summary.p50_ms);
        assert_eq!(window.p95_ms(now), summary.p95_ms);
        assert_eq!(window.p99_ms(now), summary.p99_ms);
        assert_eq!(window.average_ms(now), summary.avg_ms);
        assert_eq!(window.percentile_ms(now, 0.0), Some(1.0));
        assert_eq!(window.percentile_ms(now, 100.0), Some(100.0));
        assert_eq!(window.percentile_ms(now, f64::NAN), None);

        // Once the first slot leaves the window, its durations leave the percentiles.
        let later = start + 4 * SECOND;
        let summary = window.summary(later);
        assert_eq!(summary.samples, 67);
        assert_eq!(window.percentile_ms(later, 0.0), Some(1.0));
        assert!(
            window
                .sorted_durations(later)
                .iter()
                .all(|millis| !(*millis as u32).is_multiple_of(3))
        );
    }

    #[test]
    fn a_busy_slot_keeps_its_latest_durations_and_counts_every_one() {
        let start = Instant::now();
        let mut window = LatencyWindow::with_slots(start, 4, SECOND);
        let total = LATENCY_SLOT_DURATIONS + 36;
        for millis in 1..=total {
            window.record(start, millis as f64);
        }
        let summary = window.summary(start);
        assert_eq!(summary.samples, total);
        assert_eq!(summary.avg_ms, Some((total as f64 + 1.0) / 2.0));
        let kept = window.sorted_durations(start);
        assert_eq!(kept.len(), LATENCY_SLOT_DURATIONS);
        assert_eq!(kept.first(), Some(&37.0));
        assert_eq!(kept.last(), Some(&(total as f64)));

        // A reused slot starts over.
        window.record(start + 4 * SECOND, 7.0);
        let summary = window.summary(start + 4 * SECOND);
        assert_eq!(summary.samples, 1);
        assert_eq!(summary.p99_ms, Some(7.0));
    }

    #[test]
    fn invalid_durations_are_ignored() {
        let start = Instant::now();
        let mut window = LatencyWindow::new(start);
        window.record(start, f64::NAN);
        window.record(start, -1.0);
        window.record(start, f64::INFINITY);
        assert_eq!(window.average_ms(start), None);
        assert_eq!(window.samples(start).len(), LATENCY_SLOTS);
    }

    /// 2026-12-10T18:04:12Z.
    fn day_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_796_925_852)
    }

    #[test]
    fn disk_growth_never_wraps_into_the_wrong_sign() {
        assert_eq!(disk_growth(100, 40), 60);
        assert_eq!(disk_growth(40, 100), -60);
        assert_eq!(disk_growth(u64::MAX, 0), i64::MAX);
        assert_eq!(disk_growth(0, u64::MAX), i64::MIN);
        assert_eq!(disk_growth(u64::MAX, u64::MAX - 5), 5);
        assert_eq!(disk_growth(1 << 63, 0), i64::MAX);
    }

    #[test]
    fn digest_rolls_over_at_utc_midnight() {
        let now = day_time();
        let mut digest = DailyDigest::new(now);
        digest.record_blocks(3);
        digest.record_blocks(2);
        for millis in 1..=100 {
            digest.record_latency(f64::from(millis));
        }
        digest.record_reorg(ReorgDepth::Exact(1));
        digest.record_reorg(ReorgDepth::Exact(3));
        digest.record_reorg(ReorgDepth::Unknown);
        digest.record_peers(12);
        digest.record_peers(4);
        digest.record_peers(50);
        digest.record_disk(100 * 1024);
        digest.record_disk(90 * 1024);
        digest.record_warning("W-P2P-001", 2);
        digest.record_warning("W-EL-001", 1);
        digest.record_warning("W-P2P-001", 1);

        // Later the same day: nothing to report.
        assert_eq!(
            digest.rollover_if_needed(now + Duration::from_secs(3_600)),
            None
        );

        // 2026-12-11T00:00:01Z.
        let tomorrow = now + Duration::from_secs(5 * 3_600 + 55 * 60 + 49);
        let completed = digest.rollover_if_needed(tomorrow).expect("a new day");
        assert_eq!(
            completed,
            CompletedDigest {
                day: "2026-12-10".to_string(),
                blocks: 5,
                reorgs: 3,
                // The unmeasured one may have gone deeper than 3.
                max_reorg_depth: Some(3),
                max_reorg_depth_kind: Some("lower_bound"),
                unknown_depth_reorgs: 1,
                import_p50_ms: Some(50.0),
                import_p99_ms: Some(99.0),
                peers_min: Some(4),
                peers_max: Some(50),
                disk_growth_bytes: Some(10 * 1024),
                warnings: "W-EL-001:1,W-P2P-001:3".to_string(),
            }
        );

        // The new day starts clean, from the last disk reading.
        assert_eq!(digest.blocks, 0);
        assert_eq!(digest.peers_min, None);
        assert_eq!(digest.disk_start_bytes, Some(90 * 1024));
        assert!(digest.warnings_by_code.is_empty());
        let empty = digest
            .rollover_if_needed(tomorrow + Duration::from_secs(86_400))
            .unwrap();
        assert_eq!(empty.day, "2026-12-11");
        assert_eq!((empty.reorgs, empty.max_reorg_depth), (0, None));
        assert_eq!(empty.max_reorg_depth_kind, None);
        assert_eq!(empty.import_p50_ms, None);
        assert_eq!(empty.disk_growth_bytes, Some(0));
        assert_eq!(empty.warnings, "");
    }

    #[test]
    fn a_day_of_unmeasured_reorgs_never_reports_a_depth_of_zero() {
        let mut digest = DailyDigest::new(day_time());
        digest.record_reorg(ReorgDepth::Unknown);
        let mut drained = ReorgTally::default();
        drained.record(ReorgDepth::Unknown);
        digest.record_reorgs(drained);
        let completed = digest.complete();
        assert_eq!(completed.reorgs, 2);
        assert_eq!(completed.max_reorg_depth, None);
        assert_eq!(completed.max_reorg_depth_kind, Some("unknown"));
        assert_eq!(completed.unknown_depth_reorgs, 2);

        let mut digest = DailyDigest::new(day_time());
        digest.record_reorg(ReorgDepth::Exact(4));
        digest.record_reorg(ReorgDepth::Exact(2));
        let completed = digest.complete();
        assert_eq!(completed.max_reorg_depth, Some(4));
        assert_eq!(completed.max_reorg_depth_kind, Some("exact"));
    }

    #[test]
    fn digest_latency_memory_is_bounded() {
        let mut digest = DailyDigest::new(day_time());
        // A dev chain makes a block a second: 86,400 a day.
        for index in 0..86_400u32 {
            digest.record_latency(f64::from(index % 1_000));
        }
        assert!(digest.latencies_ms.len() <= DIGEST_LATENCY_CAPACITY);
        assert!(digest.latencies_ms.len() > DIGEST_LATENCY_CAPACITY / 4);
        let completed = digest.complete();
        let p50 = completed.import_p50_ms.unwrap();
        assert!((400.0..=600.0).contains(&p50), "p50 {p50}");
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[7.0], 99.0), Some(7.0));
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), Some(2.0));
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 99.0), Some(4.0));
    }

    #[cfg(unix)]
    #[test]
    fn sigusr1_requests_a_status_snapshot() {
        install_status_signal_handler().expect("handler registers");
        install_status_signal_handler().expect("installing twice is harmless");
        // Clear anything left by an earlier signal.
        take_status_request();

        // In process, from this thread: no child process is spawned, so none
        // can inherit a descriptor (a log file's lock) another test holds.
        // SAFETY: `raise` only delivers a signal; the handler installed above
        // just sets a flag.
        assert_eq!(unsafe { libc::raise(libc::SIGUSR1) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !take_status_request() {
            assert!(Instant::now() < deadline, "SIGUSR1 never arrived");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!take_status_request(), "a request is taken once");
    }
}
