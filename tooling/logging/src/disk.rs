//! Free space on the datadir volume and a forecast of when it runs out.
//!
//! [`DiskMonitor`] keeps periodic samples of the available space and fits a
//! least-squares line through those of the last hours. A growth rate, and the
//! runway it implies, is only reported once the samples span
//! [`DEFAULT_MIN_WINDOW`] and the available space actually went down, so a
//! fresh start or a noisy minute never produces a bogus forecast.
//!
//! Every alert is a warning: nothing has failed while space is left. A short
//! runway only counts once the volume is nearly full, because a linear forecast
//! over a burst of writes (a supernode backfilling columns, or range sync after a long outage, writes tens of GiB in hours)
//! says nothing about a volume that is mostly free.

use std::{
    collections::VecDeque,
    io,
    path::Path,
    time::{Duration, Instant},
};

use crate::widgets::write_bytes;

pub const GIB: u64 = 1024 * 1024 * 1024;

/// Samples must span at least this long before a growth rate is reported.
pub const DEFAULT_MIN_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Samples older than this are dropped, so the rate follows recent growth.
pub const DEFAULT_MAX_WINDOW: Duration = Duration::from_secs(6 * 60 * 60);
/// Upper bound on kept samples (six hours at one sample a minute is 360).
const MAX_SAMPLES: usize = 1024;

/// Below this free space the disk is critical.
pub const CRITICAL_AVAILABLE_BYTES: u64 = 5 * GIB;
/// At or above this share of the volume in use the disk is critical.
pub const CRITICAL_USED_PCT: f64 = 98.0;
/// Below this runway, in days, the disk needs attention, once the volume is
/// nearly full (see [`RUNWAY_MIN_USED_PCT`] and [`RUNWAY_MAX_AVAILABLE_BYTES`]).
pub const WARNING_RUNWAY_DAYS: f64 = 7.0;
/// The runway counts from this share of the volume in use...
pub const RUNWAY_MIN_USED_PCT: f64 = 80.0;
/// ...or below this free space. On a mostly free volume it is ignored.
pub const RUNWAY_MAX_AVAILABLE_BYTES: u64 = 50 * GIB;
/// Below this free space the disk needs attention.
pub const WARNING_AVAILABLE_BYTES: u64 = 25 * GIB;
/// At or above this share of the volume in use the disk needs attention.
pub const WARNING_USED_PCT: f64 = 95.0;

const SECS_PER_DAY: f64 = 86_400.0;

/// Size and usage of a volume, as `df` reports it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DiskSpace {
    pub total_bytes: u64,
    /// Space an unprivileged process can still write.
    pub available_bytes: u64,
    pub used_bytes: u64,
    /// `used / (used + available)`, in percent: the share `df` reports, which
    /// leaves out the blocks reserved for the superuser.
    pub used_pct: f64,
}

impl DiskSpace {
    /// From the volume size, its free blocks, and the blocks available to an
    /// unprivileged process (fewer than free when some are reserved).
    pub fn new(total_bytes: u64, free_bytes: u64, available_bytes: u64) -> Self {
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let usable = used_bytes.saturating_add(available_bytes);
        let used_pct = if usable == 0 {
            0.0
        } else {
            used_bytes as f64 / usable as f64 * 100.0
        };
        Self {
            total_bytes,
            available_bytes,
            used_bytes,
            used_pct,
        }
    }
}

/// Size and usage of the volume holding `path`.
#[cfg(unix)]
pub fn query_disk_space(path: &Path) -> io::Result<DiskSpace> {
    use std::{ffi::CString, mem::MaybeUninit, os::unix::ffi::OsStrExt};

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call, and
    // `stat` points to writable memory sized and aligned for a `statvfs`.
    // `statvfs` fills the whole struct when it returns 0, and `assume_init` only
    // runs in that case.
    let stat = unsafe {
        if libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stat.assume_init()
    };
    // The field types differ between platforms (32-bit block counts on macOS,
    // 64-bit on Linux), so the conversions are casts that are identities on some.
    #[allow(clippy::unnecessary_cast)]
    let (fragment, blocks, free, available, block_size) = (
        stat.f_frsize as u64,
        stat.f_blocks as u64,
        stat.f_bfree as u64,
        stat.f_bavail as u64,
        stat.f_bsize as u64,
    );
    // Block counts are in fragments; an unset fragment size means the block size.
    let unit = if fragment == 0 { block_size } else { fragment };
    Ok(DiskSpace::new(
        blocks.saturating_mul(unit),
        free.saturating_mul(unit),
        available.saturating_mul(unit),
    ))
}

/// Size and usage of the volume holding `path`.
#[cfg(not(unix))]
pub fn query_disk_space(_path: &Path) -> io::Result<DiskSpace> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "disk space is only queried on Unix",
    ))
}

/// How urgent the disk situation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiskHealth {
    Ok,
    Warning,
    /// Almost no space left. Still a warning: no write has failed yet.
    Critical,
}

impl DiskHealth {
    /// Diagnostic code of the incident this health opens, if any. Both levels
    /// share the warning code; `E-DISK-001` is for a write that failed.
    pub fn code(self) -> Option<&'static str> {
        match self {
            DiskHealth::Ok => None,
            DiskHealth::Warning | DiskHealth::Critical => Some("W-DISK-001"),
        }
    }
}

/// The health and the first threshold that decided it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DiskAssessment {
    pub health: DiskHealth,
    /// `runway`, `available` or `used_pct`; `none` when healthy.
    pub reason: &'static str,
}

/// Samples of the available space on one volume.
#[derive(Debug)]
pub struct DiskMonitor {
    samples: VecDeque<(Instant, u64)>,
    latest: Option<DiskSpace>,
    min_window: Duration,
    max_window: Duration,
}

impl Default for DiskMonitor {
    fn default() -> Self {
        Self::new(DEFAULT_MIN_WINDOW, DEFAULT_MAX_WINDOW)
    }
}

impl DiskMonitor {
    pub fn new(min_window: Duration, max_window: Duration) -> Self {
        Self {
            samples: VecDeque::new(),
            latest: None,
            min_window,
            max_window: max_window.max(min_window),
        }
    }

    /// Adds a sample taken at `now`.
    pub fn record(&mut self, now: Instant, space: DiskSpace) {
        self.latest = Some(space);
        self.samples.push_back((now, space.available_bytes));
        // Expired samples always go, so a gap longer than the window (a stopped
        // node, a suspended host) restarts the forecast instead of fitting a line
        // through it. The sample just added is never expired, so one is left.
        // The count cap keeps at least two, for a slope.
        while let Some(&(oldest, _)) = self.samples.front() {
            let too_old = now.saturating_duration_since(oldest) > self.max_window;
            let too_many = self.samples.len() > MAX_SAMPLES && self.samples.len() > 2;
            if too_old || too_many {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// The last sample.
    pub fn latest(&self) -> Option<DiskSpace> {
        self.latest
    }

    /// Bytes consumed per day, from the least-squares slope of the samples.
    /// `None` until the samples span the minimum window, and whenever the
    /// available space did not go down over it (flat or shrinking usage).
    pub fn growth_bytes_per_day(&self) -> Option<f64> {
        let (&(first_at, first_available), &(last_at, last_available)) =
            (self.samples.front()?, self.samples.back()?);
        if last_at.saturating_duration_since(first_at) < self.min_window
            || last_available >= first_available
        {
            return None;
        }

        let count = self.samples.len() as f64;
        let points = || {
            self.samples.iter().map(move |&(at, available)| {
                (
                    at.saturating_duration_since(first_at).as_secs_f64(),
                    available as f64,
                )
            })
        };
        let mean_x = points().map(|(x, _)| x).sum::<f64>() / count;
        let mean_y = points().map(|(_, y)| y).sum::<f64>() / count;
        let (covariance, variance) = points().fold((0.0, 0.0), |(cov, var), (x, y)| {
            let dx = x - mean_x;
            (cov + dx * (y - mean_y), var + dx * dx)
        });
        if variance <= 0.0 {
            return None;
        }
        // Available space falls as the disk fills: a negative slope is growth.
        let growth_per_day = -(covariance / variance) * SECS_PER_DAY;
        (growth_per_day.is_finite() && growth_per_day > 0.0).then_some(growth_per_day)
    }

    /// Days until the volume is full at the current growth rate.
    pub fn runway_days(&self) -> Option<f64> {
        let growth = self.growth_bytes_per_day()?;
        Some(self.latest?.available_bytes as f64 / growth)
    }

    /// Health of the volume after the last sample.
    pub fn assess(&self) -> DiskAssessment {
        let Some(space) = self.latest else {
            return DiskAssessment {
                health: DiskHealth::Ok,
                reason: "none",
            };
        };
        // A forecast alone never makes the disk critical, and only counts on a
        // volume that is getting full.
        let nearly_full = space.used_pct >= RUNWAY_MIN_USED_PCT
            || space.available_bytes < RUNWAY_MAX_AVAILABLE_BYTES;
        let short_runway = nearly_full
            && self
                .runway_days()
                .is_some_and(|days| days < WARNING_RUNWAY_DAYS);
        let checks = [
            (
                DiskHealth::Critical,
                space.available_bytes < CRITICAL_AVAILABLE_BYTES,
                "available",
            ),
            (
                DiskHealth::Critical,
                space.used_pct >= CRITICAL_USED_PCT,
                "used_pct",
            ),
            (DiskHealth::Warning, short_runway, "runway"),
            (
                DiskHealth::Warning,
                space.available_bytes < WARNING_AVAILABLE_BYTES,
                "available",
            ),
            (
                DiskHealth::Warning,
                space.used_pct >= WARNING_USED_PCT,
                "used_pct",
            ),
        ];
        checks.into_iter().find(|(_, hit, _)| *hit).map_or(
            DiskAssessment {
                health: DiskHealth::Ok,
                reason: "none",
            },
            |(health, _, reason)| DiskAssessment { health, reason },
        )
    }

    /// `71% (~38d left, +1.9 GiB/d)` once a growth rate is known, otherwise
    /// `71% (142 GiB free)`. `None` before the first sample.
    pub fn summary(&self) -> Option<String> {
        let space = self.latest?;
        let mut out = format!("{:.0}% (", space.used_pct);
        match (self.runway_days(), self.growth_bytes_per_day()) {
            (Some(days), Some(growth)) => {
                write_runway(&mut out, days);
                out.push_str(" left, +");
                let _ = write_bytes(&mut out, growth as u64);
                out.push_str("/d)");
            }
            _ => {
                let _ = write_bytes(&mut out, space.available_bytes);
                out.push_str(" free)");
            }
        }
        Some(out)
    }
}

/// `~38d`, or `~18h` under a day.
fn write_runway(out: &mut String, days: f64) {
    if days >= 1.0 {
        out.push_str(&format!("~{days:.0}d"));
    } else {
        out.push_str(&format!("~{:.0}h", (days * 24.0).max(0.0)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);
    const TIB: u64 = 1024 * GIB;

    fn space(available: u64) -> DiskSpace {
        DiskSpace::new(2 * TIB, available, available)
    }

    /// Samples one per minute for `minutes`, losing `per_minute` bytes each time.
    fn filled(minutes: u32, start_available: u64, per_minute: u64) -> DiskMonitor {
        let mut monitor = DiskMonitor::default();
        let start = Instant::now();
        for minute in 0..=minutes {
            let available = start_available - u64::from(minute) * per_minute;
            monitor.record(start + MINUTE * minute, space(available));
        }
        monitor
    }

    /// Thirty samples, one a minute, on a `total`-byte volume, losing
    /// `per_day` bytes a day and ending with `end_available` free.
    fn filling(total: u64, end_available: u64, per_day: u64) -> DiskMonitor {
        let per_minute = per_day / 1440;
        let mut monitor = DiskMonitor::default();
        let start = Instant::now();
        for minute in 0..=30u32 {
            let available = end_available + u64::from(30 - minute) * per_minute;
            monitor.record(
                start + MINUTE * minute,
                DiskSpace::new(total, available, available),
            );
        }
        monitor
    }

    #[test]
    fn queries_the_volume_of_a_real_directory() {
        let dir = crate::test_tempdir().expect("temp dir");
        let space = query_disk_space(dir.path()).expect("statvfs on a temp dir");
        assert!(space.total_bytes > 0);
        assert!(space.available_bytes <= space.total_bytes);
        assert!(space.used_bytes <= space.total_bytes);
        assert!((0.0..=100.0).contains(&space.used_pct));
        assert!(query_disk_space(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn used_share_leaves_out_reserved_blocks() {
        // 100 bytes, 20 free of which 10 are reserved: 80 used, 10 available.
        let space = DiskSpace::new(100, 20, 10);
        assert_eq!(space.used_bytes, 80);
        assert!((space.used_pct - 80.0 / 90.0 * 100.0).abs() < 1e-9);
        assert_eq!(DiskSpace::new(0, 0, 0).used_pct, 0.0);
    }

    #[test]
    fn no_rate_before_the_minimum_window() {
        let monitor = filled(9, TIB, GIB);
        assert_eq!(monitor.growth_bytes_per_day(), None);
        assert_eq!(monitor.runway_days(), None);
        assert_eq!(monitor.summary().unwrap(), "50% (1015 GiB free)");
    }

    #[test]
    fn no_rate_when_usage_is_flat_or_shrinking() {
        let flat = filled(30, TIB, 0);
        assert_eq!(flat.growth_bytes_per_day(), None);

        let mut shrinking = DiskMonitor::default();
        let start = Instant::now();
        for minute in 0..=30u32 {
            shrinking.record(
                start + MINUTE * minute,
                space(TIB + u64::from(minute) * GIB),
            );
        }
        assert_eq!(shrinking.growth_bytes_per_day(), None);
        assert_eq!(shrinking.runway_days(), None);
    }

    #[test]
    fn steady_growth_gives_rate_and_runway() {
        // 1 GiB a minute is 1440 GiB a day; 994 GiB left after 30 minutes.
        let monitor = filled(30, TIB, GIB);
        let growth = monitor
            .growth_bytes_per_day()
            .expect("rate after 30 minutes");
        assert!((growth / GIB as f64 - 1440.0).abs() < 1e-6);
        let runway = monitor.runway_days().unwrap();
        assert!((runway - 994.0 / 1440.0).abs() < 1e-6);
        assert_eq!(monitor.summary().unwrap(), "51% (~17h left, +1.4 TiB/d)");
    }

    #[test]
    fn noisy_samples_are_smoothed() {
        // 100 MiB a minute of growth with ±2 GiB of alternating noise.
        let mut monitor = DiskMonitor::default();
        let start = Instant::now();
        let per_minute = 100 * 1024 * 1024;
        for minute in 0..=120u32 {
            let trend = TIB - u64::from(minute) * per_minute;
            let noisy = if minute % 2 == 0 {
                trend + 2 * GIB
            } else {
                trend - 2 * GIB
            };
            monitor.record(start + MINUTE * minute, space(noisy));
        }
        let growth = monitor.growth_bytes_per_day().unwrap();
        let expected = (per_minute * 1440) as f64;
        assert!(
            (growth - expected).abs() / expected < 0.05,
            "growth {growth} vs {expected}"
        );
    }

    #[test]
    fn old_samples_leave_the_window() {
        let mut monitor = DiskMonitor::new(MINUTE, 10 * MINUTE);
        let start = Instant::now();
        // An old burst of growth, then a long flat stretch.
        monitor.record(start, space(TIB + 100 * GIB));
        for minute in 1..=30u32 {
            monitor.record(start + MINUTE * minute, space(TIB));
        }
        assert_eq!(monitor.growth_bytes_per_day(), None);
    }

    #[test]
    fn a_gap_longer_than_the_window_restarts_the_forecast() {
        let (min_window, max_window) = (10 * MINUTE, 60 * MINUTE);
        let mut monitor = DiskMonitor::new(min_window, max_window);
        let start = Instant::now();
        // Steady growth: one GiB a minute for 20 minutes gives a runway.
        for minute in 0..=20u32 {
            monitor.record(
                start + MINUTE * minute,
                space(TIB - u64::from(minute) * GIB),
            );
        }
        assert!(monitor.runway_days().is_some());

        // Two hours later, one sample: everything before it expired.
        let resumed = start + MINUTE * 140;
        monitor.record(resumed, space(TIB - 500 * GIB));
        assert_eq!(monitor.samples.len(), 1);
        assert_eq!(monitor.runway_days(), None);

        // The forecast comes back only once the minimum window is rebuilt.
        for minute in 1..10u32 {
            let available = TIB - (500 + u64::from(minute)) * GIB;
            monitor.record(resumed + MINUTE * minute, space(available));
            assert_eq!(monitor.runway_days(), None, "minute {minute}");
        }
        monitor.record(resumed + min_window, space(TIB - 510 * GIB));
        assert!(monitor.runway_days().is_some());
    }

    #[test]
    fn thresholds_move_health_between_ok_warning_and_critical() {
        // 176 GiB in use, so the share in use stays under the thresholds
        // unless free space is tiny.
        let assess = |available: u64| {
            let mut monitor = DiskMonitor::default();
            let total = available + 176 * GIB;
            monitor.record(Instant::now(), DiskSpace::new(total, available, available));
            monitor.assess()
        };
        assert_eq!(assess(500 * GIB).health, DiskHealth::Ok);
        assert_eq!(assess(500 * GIB).reason, "none");
        assert_eq!(assess(24 * GIB).health, DiskHealth::Warning);
        assert_eq!(assess(24 * GIB).reason, "available");
        assert_eq!(assess(4 * GIB).health, DiskHealth::Critical);

        let used = |pct: f64| {
            let mut monitor = DiskMonitor::default();
            // 10 TiB volume, so free space stays above every byte threshold.
            let total = 10 * TIB;
            let available = (total as f64 * (100.0 - pct) / 100.0) as u64;
            monitor.record(Instant::now(), DiskSpace::new(total, available, available));
            monitor.assess()
        };
        assert_eq!(used(94.0).health, DiskHealth::Ok);
        assert_eq!(used(95.5).health, DiskHealth::Warning);
        assert_eq!(used(95.5).reason, "used_pct");
        assert_eq!(used(98.5).health, DiskHealth::Critical);
        assert_eq!(used(98.5).reason, "used_pct");
        assert_eq!(assess(4 * GIB).reason, "available");
    }

    /// Snap sync writes several TiB a day for a few hours. On a volume 40% in
    /// use with 450 GiB free, the forecast reads `~2h left` but the disk is fine.
    #[test]
    fn a_write_burst_on_a_mostly_free_volume_is_not_an_alert() {
        let monitor = filling(750 * GIB, 450 * GIB, 6 * TIB);
        assert_eq!(monitor.summary().unwrap(), "40% (~2h left, +6.0 TiB/d)");
        assert!(monitor.runway_days().unwrap() < 1.0);
        assert_eq!(
            monitor.assess(),
            DiskAssessment {
                health: DiskHealth::Ok,
                reason: "none"
            }
        );

        // Even with under an hour left by the forecast.
        let monitor = filling(2 * TIB, TIB, 40 * TIB);
        assert!(monitor.runway_days().unwrap() < 1.0 / 24.0);
        assert_eq!(monitor.assess().health, DiskHealth::Ok);
    }

    #[test]
    fn a_short_runway_warns_only_once_the_volume_is_nearly_full() {
        let runway_warning = DiskAssessment {
            health: DiskHealth::Warning,
            reason: "runway",
        };
        // 85% in use (307 GiB free) losing 1440 GiB a day: hours left, but
        // nothing failed, so a warning and never critical.
        let fast = filling(2 * TIB, 307 * GIB, 1440 * GIB);
        assert!(fast.latest().unwrap().used_pct >= RUNWAY_MIN_USED_PCT);
        assert_eq!(fast.assess(), runway_warning);
        // Same volume, ~3.5 days left.
        assert_eq!(
            filling(2 * TIB, 307 * GIB, 88 * GIB).assess(),
            runway_warning
        );
        // Same volume, more than a week left.
        assert_eq!(
            filling(2 * TIB, 307 * GIB, 30 * GIB).assess().health,
            DiskHealth::Ok
        );

        // Under 80% in use but under 50 GiB free: 40 GiB of 100 GiB.
        let small = filling(100 * GIB, 40 * GIB, 144 * GIB);
        assert!(small.latest().unwrap().used_pct < RUNWAY_MIN_USED_PCT);
        assert_eq!(small.assess(), runway_warning);
        // 60 GiB free of 100 GiB at the same growth: neither gate holds.
        assert_eq!(
            filling(100 * GIB, 60 * GIB, 144 * GIB).assess().health,
            DiskHealth::Ok
        );
    }

    #[test]
    fn only_real_capacity_pressure_is_critical() {
        // Under 5 GiB free while filling fast: critical by free space, not runway.
        let assessment = filling(2 * TIB, 4 * GIB, 100 * GIB).assess();
        assert_eq!(
            assessment,
            DiskAssessment {
                health: DiskHealth::Critical,
                reason: "available"
            }
        );
        // 10 GiB free of 300 GiB and an hour left: still only a warning.
        assert_eq!(
            filling(300 * GIB, 10 * GIB, 240 * GIB).assess(),
            DiskAssessment {
                health: DiskHealth::Warning,
                reason: "runway"
            }
        );
    }

    #[test]
    fn every_health_opens_the_warning_code() {
        assert_eq!(DiskHealth::Ok.code(), None);
        assert_eq!(DiskHealth::Warning.code(), Some("W-DISK-001"));
        assert_eq!(DiskHealth::Critical.code(), Some("W-DISK-001"));
        assert!(DiskHealth::Critical > DiskHealth::Warning);
    }
}
