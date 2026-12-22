//! Formatting primitives: UTC timestamps, human units, hash shortening, small
//! visualizations, and the cached terminal width.

use std::{
    borrow::Cow,
    fmt::{self, Write},
    sync::{
        Once,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Calendar date and time of day in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millisecond: u32,
}

/// Converts days since 1970-01-01 to a (year, month, day) civil date.
/// Howard Hinnant's `civil_from_days`: <https://howardhinnant.github.io/date_algorithms.html>.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl UtcDateTime {
    pub fn from_system_time(time: SystemTime) -> Self {
        // Times before the epoch only happen with a broken clock; clamp to it.
        let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        let total_seconds = since_epoch.as_secs() as i64;
        let days = total_seconds.div_euclid(86_400);
        let second_of_day = total_seconds.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: second_of_day / 3_600,
            minute: second_of_day % 3_600 / 60,
            second: second_of_day % 60,
            millisecond: since_epoch.subsec_millis(),
        }
    }

    /// Days since the epoch, used to detect a UTC day change.
    pub fn day_number(time: SystemTime) -> u64 {
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 86_400
    }

    /// The time a `YYYY-MM-DDTHH:MM:SS[.fff]Z` text names, as
    /// [`format_utc_rfc3339`] writes it: UTC only, at most nine fraction
    /// digits. `None` for anything else, or a time before 1970.
    pub fn parse_rfc3339(text: &str) -> Option<SystemTime> {
        let text = text.strip_suffix('Z')?;
        let (date, time) = text.split_once('T')?;
        let number = |digits: &str, width: usize| -> Option<u64> {
            (digits.len() == width && digits.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| digits.parse().ok())
                .flatten()
        };
        let mut date_parts = date.split('-');
        let year = number(date_parts.next()?, 4)?;
        let month = number(date_parts.next()?, 2)?;
        let day = number(date_parts.next()?, 2)?;
        if date_parts.next().is_some() {
            return None;
        }
        let (clock, fraction) = match time.split_once('.') {
            Some((clock, fraction)) => (clock, Some(fraction)),
            None => (time, None),
        };
        let mut clock_parts = clock.split(':');
        let hour = number(clock_parts.next()?, 2)?;
        let minute = number(clock_parts.next()?, 2)?;
        let second = number(clock_parts.next()?, 2)?;
        if clock_parts.next().is_some()
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        let nanos = match fraction {
            None => 0,
            Some(fraction) => {
                let width = fraction.len();
                if width == 0 || width > 9 {
                    return None;
                }
                number(fraction, width)? * 10u64.pow(9 - width as u32)
            }
        };
        let days = days_from_civil(year as i64, month as u32, day as u32);
        let seconds =
            u64::try_from(days).ok()?.checked_mul(86_400)? + hour * 3_600 + minute * 60 + second;
        UNIX_EPOCH.checked_add(std::time::Duration::new(seconds, nanos as u32))
    }
}

/// Converts a (year, month, day) civil date to days since 1970-01-01: the
/// inverse of [`civil_from_days`] (Howard Hinnant's `days_from_civil`).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let shifted_month = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Writes `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn write_utc_rfc3339<W: Write + ?Sized>(out: &mut W, time: SystemTime) -> fmt::Result {
    let t = UtcDateTime::from_system_time(time);
    write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second, t.millisecond
    )
}

/// Writes `HH:MM:SS.mmmZ`: the pretty console's clock. The `Z` says UTC
/// outright, so a reader in another zone never takes it for local time.
pub fn write_utc_pretty<W: Write + ?Sized>(out: &mut W, time: SystemTime) -> fmt::Result {
    let t = UtcDateTime::from_system_time(time);
    write!(
        out,
        "{:02}:{:02}:{:02}.{:03}Z",
        t.hour, t.minute, t.second, t.millisecond
    )
}

/// Writes the UTC date, `YYYY-MM-DD`.
pub fn write_utc_date<W: Write + ?Sized>(out: &mut W, time: SystemTime) -> fmt::Result {
    let t = UtcDateTime::from_system_time(time);
    write!(out, "{:04}-{:02}-{:02}", t.year, t.month, t.day)
}

pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let mut out = String::with_capacity(24);
    let _ = write_utc_rfc3339(&mut out, time);
    out
}

pub fn format_utc_pretty(time: SystemTime) -> String {
    let mut out = String::with_capacity(13);
    let _ = write_utc_pretty(&mut out, time);
    out
}

/// Binary sizes: `512 B`, `4.2 KiB`, `512 MiB`, `2.0 GiB`.
pub fn write_bytes<W: Write + ?Sized>(out: &mut W, bytes: u64) -> fmt::Result {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return write!(out, "{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value < 100.0 {
        write!(out, "{value:.1} {}", UNITS[unit])
    } else {
        write!(out, "{value:.0} {}", UNITS[unit])
    }
}

pub fn format_bytes(bytes: u64) -> String {
    let mut out = String::new();
    let _ = write_bytes(&mut out, bytes);
    out
}

/// Millisecond durations, one token each: `0ms`, `72.8ms`, `313ms`, `10.6s`,
/// `3m12s`. The unit is picked from the rounded value, so `999.6` is `1.0s`
/// and never `1000ms`.
///
/// A negative duration is a lead or an overrun (a block early for its slot, a
/// deadline missed): whole milliseconds below a second (`-12ms`), then the
/// same units (`-1.2s`).
pub fn write_duration_ms<W: Write + ?Sized>(out: &mut W, millis: f64) -> fmt::Result {
    if !millis.is_finite() {
        return write!(out, "{millis}ms");
    }
    let whole = millis.abs().round();
    if millis < 0.0 {
        if whole == 0.0 {
            return out.write_str("0ms");
        }
        out.write_char('-')?;
        if whole < 1_000.0 {
            return write!(out, "{whole}ms");
        }
    }
    let millis = millis.abs();
    // Rounded by hand: formatting rounds ties to even, which would make
    // `59_950` ms `60.0s` or `59.9s` depending on its last bit.
    let tenths = (millis * 10.0).round();
    let second_tenths = (millis / 100.0).round();
    if tenths < 1.0 {
        out.write_str("0ms")
    } else if tenths < 1_000.0 {
        write!(out, "{:.1}ms", tenths / 10.0)
    } else if whole < 1_000.0 {
        write!(out, "{whole}ms")
    } else if second_tenths < 600.0 {
        write!(out, "{:.1}s", second_tenths / 10.0)
    } else {
        write_duration_secs(out, (millis / 1_000.0).round() as u64)
    }
}

pub fn format_duration_ms(millis: f64) -> String {
    let mut out = String::new();
    let _ = write_duration_ms(&mut out, millis);
    out
}

/// Second durations, one token each: `42s`, `4m12s`, `2h05m`, `14d6h`.
pub fn write_duration_secs<W: Write + ?Sized>(out: &mut W, secs: u64) -> fmt::Result {
    if secs < 60 {
        write!(out, "{secs}s")
    } else if secs < 3_600 {
        write!(out, "{}m{:02}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        write!(out, "{}h{:02}m", secs / 3_600, secs % 3_600 / 60)
    } else {
        write!(out, "{}d{}h", secs / 86_400, secs % 86_400 / 3_600)
    }
}

pub fn format_duration_secs(secs: u64) -> String {
    let mut out = String::new();
    let _ = write_duration_secs(&mut out, secs);
    out
}

/// The milliseconds in a `Duration` as its `Debug` writes it (`22.839287ms`,
/// `1.234567s`, `450.12µs`, `80ns`), as `elapsed = ?duration` logs it. `None`
/// for any other text, so only a whole duration is ever reformatted.
pub fn parse_debug_duration(text: &str) -> Option<f64> {
    let digits = text.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let (number, unit) = text.split_at(digits);
    let scale = match unit {
        "s" => 1_000.0,
        "ms" => 1.0,
        "µs" => 1e-3,
        "ns" => 1e-6,
        _ => return None,
    };
    // `f64` also parses `.5` and `5.`, which `Duration` never writes.
    let bounded_by_digits = number.starts_with(|c: char| c.is_ascii_digit())
        && number.ends_with(|c: char| c.is_ascii_digit());
    let value: f64 = number.parse().ok().filter(|_| bounded_by_digits)?;
    Some(value * scale)
}

/// Thousands separators: `22,345,678`. Allocates nothing: the pretty layout
/// calls it for every count it logs.
pub fn write_thousands<W: Write + ?Sized>(out: &mut W, value: u64) -> fmt::Result {
    // `u64::MAX` has 20 digits.
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    let mut rest = value;
    loop {
        start -= 1;
        digits[start] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let count = digits.len() - start;
    for (index, digit) in digits[start..].iter().enumerate() {
        if index > 0 && (count - index) % 3 == 0 {
            out.write_char(',')?;
        }
        out.write_char(char::from(*digit))?;
    }
    Ok(())
}

pub fn format_thousands(value: u64) -> String {
    let mut out = String::new();
    let _ = write_thousands(&mut out, value);
    out
}

/// Short counts for tight columns: `42`, `62.4k`, `126.8M`, `1.71B`. Thousands
/// and millions keep one decimal; billions keep two below `10B`, one below
/// `1000B` and none above. A value that rounds up to `1000.0` of a unit moves to
/// the next one (`999,950` is `1.0M`). Allocates nothing.
pub fn write_compact_count<W: Write + ?Sized>(out: &mut W, value: u64) -> fmt::Result {
    if value < 1_000 {
        return write!(out, "{value}");
    }
    let value = value as f64;
    for (scale, suffix) in [(1e3, "k"), (1e6, "M")] {
        let scaled = value / scale;
        if scaled < 999.95 {
            return write!(out, "{scaled:.1}{suffix}");
        }
    }
    let billions = value / 1e9;
    if billions < 9.995 {
        write!(out, "{billions:.2}B")
    } else if billions < 999.95 {
        write!(out, "{billions:.1}B")
    } else {
        write!(out, "{billions:.0}B")
    }
}

pub fn format_compact_count(value: u64) -> String {
    let mut out = String::new();
    let _ = write_compact_count(&mut out, value);
    out
}

/// Whether `s` is a full 32-byte hash: `0x` plus 64 hex digits, or 64 hex digits.
fn full_hash_digits(s: &str) -> Option<&str> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    (digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(digits)
}

/// Whether `s` is a full 32-byte hash that [`shorten_hash`] would shorten.
pub fn is_full_hash(s: &str) -> bool {
    full_hash_digits(s).is_some()
}

/// Shortens a full 32-byte hash to `0x1234..abcd`: the shape a call site that
/// shortens its own root writes (`ethlambda_types::ShortRoot`), so one line
/// never shows two styles. The digits kept are lowercase, as `ShortRoot`
/// writes them, whatever case the hash came in, so one root reads the same
/// either way. The dots are ASCII whatever `_ascii` says. Anything else,
/// including already-short hashes, is returned unchanged.
pub fn shorten_hash(hex: &str, ascii: bool) -> Cow<'_, str> {
    if !is_full_hash(hex) {
        return Cow::Borrowed(hex);
    }
    let mut short = String::with_capacity(12);
    let _ = write_short_hash(&mut short, hex, ascii);
    Cow::Owned(short)
}

/// Writes [`shorten_hash`] output without allocating.
pub fn write_short_hash<W: Write + ?Sized>(out: &mut W, hex: &str, _ascii: bool) -> fmt::Result {
    let Some(digits) = full_hash_digits(hex) else {
        return out.write_str(hex);
    };
    out.write_str("0x")?;
    write_lowercase(out, &digits[..4])?;
    out.write_str("..")?;
    write_lowercase(out, &digits[60..])
}

/// Writes `ascii` with its letters lowercased.
fn write_lowercase<W: Write + ?Sized>(out: &mut W, ascii: &str) -> fmt::Result {
    ascii
        .bytes()
        .try_for_each(|byte| out.write_char(char::from(byte.to_ascii_lowercase())))
}

/// A `width`-cell bar: `█` filled and `░` empty (`#` and `-` in ASCII mode).
/// Percentages outside `0..=100` (or NaN) are clamped.
pub fn render_progress_bar(pct: f64, width: usize, ascii: bool) -> String {
    let pct = if pct.is_nan() {
        0.0
    } else {
        pct.clamp(0.0, 100.0)
    };
    let filled = ((pct / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let (full, empty) = if ascii { ("#", "-") } else { ("█", "░") };
    let mut bar = String::with_capacity(width * full.len());
    for _ in 0..filled {
        bar.push_str(full);
    }
    for _ in filled..width {
        bar.push_str(empty);
    }
    bar
}

/// One cell per sample, scaled between the smallest and largest present sample.
/// A missing sample (`None`) renders as `·`, never as zero. In ASCII mode it is a
/// space, because `.` is already the lowest ASCII level.
pub fn render_sparkline(samples: &[Option<f64>], ascii: bool) -> String {
    const UNICODE_LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    const ASCII_LEVELS: [char; 8] = ['.', '_', '-', '=', '+', '*', '#', '%'];
    let levels = if ascii {
        &ASCII_LEVELS
    } else {
        &UNICODE_LEVELS
    };
    let missing = if ascii { ' ' } else { '·' };

    let present = || samples.iter().flatten().copied().filter(|v| v.is_finite());
    let min = present().fold(f64::INFINITY, f64::min);
    let max = present().fold(f64::NEG_INFINITY, f64::max);

    samples
        .iter()
        .map(|sample| match sample {
            Some(value) if value.is_finite() => {
                let span = max - min;
                let index = if span > 0.0 {
                    (((value - min) / span) * (levels.len() - 1) as f64).round() as usize
                } else {
                    // A flat series sits mid-height so it isn't read as "nothing".
                    levels.len() / 2
                };
                levels[index.min(levels.len() - 1)]
            }
            _ => missing,
        })
        .collect()
}

/// Display columns `s` takes on a terminal: wide glyphs count two, combining
/// marks none (`unicode-width`), and escape sequences (CSI such as colors, OSC
/// such as links and titles, in their ESC and C1 forms) none at all, so a
/// colored or linked line measures what it shows.
pub fn display_width(s: &str) -> usize {
    use unicode_width::UnicodeWidthChar;

    let mut width = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                Some('[') => skip_until_final(&mut chars),
                Some(']' | 'P' | 'X' | '^' | '_') => skip_until_terminator(&mut chars),
                _ => {}
            },
            '\u{9b}' => skip_until_final(&mut chars),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => {
                skip_until_terminator(&mut chars)
            }
            c => width += c.width().unwrap_or(0),
        }
    }
    width
}

/// Skips a CSI sequence's parameters up to and including its final byte.
fn skip_until_final(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if ('\x40'..='\x7e').contains(&c) {
            return;
        }
    }
}

/// Skips a string sequence (OSC, DCS, ...) up to and including BEL or ST.
fn skip_until_terminator(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        match c {
            '\x07' | '\u{9c}' => return,
            '\x1b' if chars.peek() == Some(&'\\') => {
                chars.next();
                return;
            }
            _ => {}
        }
    }
}

/// Columns assumed when the output is not a terminal or its size is unknown.
pub const DEFAULT_TERMINAL_WIDTH: usize = 120;

static TERMINAL_WIDTH: AtomicUsize = AtomicUsize::new(0);
static TERMINAL_WIDTH_STALE: AtomicBool = AtomicBool::new(true);
static SIGWINCH_INSTALLED: Once = Once::new();

/// Terminal columns of the console (stdout, else stderr). The value is cached: it is only queried again
/// after a `SIGWINCH` (installed by [`install_sigwinch_handler`]), so formatting
/// an event costs two atomic loads, not an `ioctl`.
pub fn terminal_width() -> usize {
    // Load before swapping: the steady state then never writes the shared line.
    if TERMINAL_WIDTH_STALE.load(Ordering::Relaxed)
        && TERMINAL_WIDTH_STALE.swap(false, Ordering::Relaxed)
    {
        TERMINAL_WIDTH.store(query_terminal_width(), Ordering::Relaxed);
    }
    match TERMINAL_WIDTH.load(Ordering::Relaxed) {
        0 => DEFAULT_TERMINAL_WIDTH,
        width => width,
    }
}

/// Marks the cached width stale on every `SIGWINCH`. Idempotent. Never called
/// under [`crate::config::RuntimePolicy::Shadow`], which installs no handler. The handler
/// only stores to an atomic, which is async-signal-safe, and is chained through
/// the same registry tokio uses, so other `SIGWINCH` users keep working.
pub fn install_sigwinch_handler() {
    #[cfg(unix)]
    SIGWINCH_INSTALLED.call_once(|| {
        // SAFETY: the action only performs an atomic store, which is
        // async-signal-safe. If registration fails the width stays as first
        // measured, which only affects layout.
        let _ = unsafe {
            signal_hook_registry::register(libc::SIGWINCH, || {
                TERMINAL_WIDTH_STALE.store(true, Ordering::Relaxed);
            })
        };
    });
    #[cfg(not(unix))]
    SIGWINCH_INSTALLED.call_once(|| {});
}

#[cfg(unix)]
fn query_terminal_width() -> usize {
    use std::io::IsTerminal;

    // The console is stdout, or stderr for the commands whose stdout carries
    // their product: whichever is the terminal.
    let fd = if std::io::stdout().is_terminal() {
        libc::STDOUT_FILENO
    } else if std::io::stderr().is_terminal() {
        libc::STDERR_FILENO
    } else {
        return DEFAULT_TERMINAL_WIDTH;
    };
    let mut size: libc::winsize = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes a `winsize` into the pointer we pass, which points
    // to a valid, initialized struct of that type.
    let result = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) };
    if result == 0 && size.ws_col > 0 {
        usize::from(size.ws_col)
    } else {
        columns_from_env()
    }
}

#[cfg(not(unix))]
fn query_terminal_width() -> usize {
    columns_from_env()
}

fn columns_from_env() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|columns| columns.trim().parse::<usize>().ok())
        .filter(|columns| *columns > 0)
        .unwrap_or(DEFAULT_TERMINAL_WIDTH)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn at(secs: u64, millis: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis)
    }

    #[test]
    fn civil_dates_match_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_797), (2026, 12, 10));
    }

    #[test]
    fn timestamps_render_in_utc() {
        // 2026-12-10T18:04:12.142Z
        let time = at(1_796_925_852, 142);
        assert_eq!(format_utc_rfc3339(time), "2026-12-10T18:04:12.142Z");
        assert_eq!(format_utc_pretty(time), "18:04:12.142Z");
        assert_eq!(format_utc_rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        let mut date = String::new();
        write_utc_date(&mut date, time).unwrap();
        assert_eq!(date, "2026-12-10");
        // The last millisecond of a day is still that day.
        let mut date = String::new();
        write_utc_date(&mut date, at(1_796_947_199, 999)).unwrap();
        assert_eq!(date, "2026-12-10");
    }

    #[test]
    fn byte_sizes_are_binary_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(4_300), "4.2 KiB");
        assert_eq!(format_bytes(512 * 1024 * 1024), "512 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
        assert_eq!(format_bytes(u64::MAX), "16.0 EiB");
    }

    #[test]
    fn display_width_counts_columns_and_ignores_escapes() {
        assert_eq!(display_width("slot=12"), 7);
        assert_eq!(display_width("\x1b[1;31mERROR\x1b[0m"), 5);
        assert_eq!(
            display_width("\x1b]8;;https://x\x1b\\link\x1b]8;;\x1b\\"),
            4
        );
        assert_eq!(display_width("\x1b]2;title\x07after"), 5);
        // Wide glyphs take two columns, combining marks none.
        assert_eq!(display_width("区块"), 4);
        assert_eq!(display_width("e\u{301}"), 1);
        assert_eq!(display_width("│ ↳ ✓"), 5);
        assert_eq!(display_width(""), 0);
    }

    #[test]
    fn durations_scale() {
        for (millis, expected) in [
            (0.0, "0ms"),
            (0.049, "0ms"),
            (0.05, "0.1ms"),
            (22.839287, "22.8ms"),
            (72.8, "72.8ms"),
            (99.94, "99.9ms"),
            // A value that rounds up to the next unit is written in it.
            (99.95, "100ms"),
            (312.6, "313ms"),
            (999.4, "999ms"),
            (999.5, "1.0s"),
            (1_420.0, "1.4s"),
            (10_640.0, "10.6s"),
            (12_000.0, "12.0s"),
            (59_949.0, "59.9s"),
            (59_950.0, "1m00s"),
            (192_000.0, "3m12s"),
            (1_139_000.0, "18m59s"),
            // A lead or an overrun.
            (-0.3, "0ms"),
            (-12.0, "-12ms"),
            (-999.6, "-1.0s"),
            (-1_240.0, "-1.2s"),
            (-192_000.0, "-3m12s"),
            (f64::NAN, "NaNms"),
            (f64::INFINITY, "infms"),
        ] {
            assert_eq!(format_duration_ms(millis), expected, "{millis}");
        }
        for (secs, expected) in [
            (0, "0s"),
            (42, "42s"),
            (60, "1m00s"),
            (252, "4m12s"),
            (7_500, "2h05m"),
            (14 * 86_400 + 6 * 3_600, "14d6h"),
        ] {
            assert_eq!(format_duration_secs(secs), expected, "{secs}");
        }
    }

    #[test]
    fn debug_durations_parse_and_nothing_else_does() {
        for nanos in [0u64, 80, 450_120, 13_693_306, 22_839_287, 1_234_567_000] {
            let duration = Duration::from_nanos(nanos);
            let millis = parse_debug_duration(&format!("{duration:?}")).expect("a duration");
            assert!(
                (millis - nanos as f64 / 1e6).abs() < 1e-9,
                "{duration:?} parsed as {millis}"
            );
        }
        let shown = |text| parse_debug_duration(text).map(format_duration_ms);
        assert_eq!(shown("22.839287ms").as_deref(), Some("22.8ms"));
        assert_eq!(shown("13.693306ms").as_deref(), Some("13.7ms"));
        assert_eq!(shown("1.234567s").as_deref(), Some("1.2s"));
        assert_eq!(shown("450.12µs").as_deref(), Some("0.5ms"));
        for other in [
            "", "ms", "22", "5 ms", "-5ms", ".5ms", "5.ms", "1.2.3s", "5m", "5ms ago", "3m12s",
        ] {
            assert_eq!(parse_debug_duration(other), None, "{other:?}");
        }
    }

    #[test]
    fn thousands_get_separators() {
        assert_eq!(format_thousands(0), "0");
        assert_eq!(format_thousands(999), "999");
        assert_eq!(format_thousands(1_000), "1,000");
        assert_eq!(format_thousands(22_345_678), "22,345,678");
        assert_eq!(format_thousands(u64::MAX), "18,446,744,073,709,551,615");
    }

    #[test]
    fn compact_counts_keep_a_short_fixed_shape() {
        assert_eq!(format_compact_count(0), "0");
        assert_eq!(format_compact_count(42), "42");
        assert_eq!(format_compact_count(999), "999");
        assert_eq!(format_compact_count(1_000), "1.0k");
        assert_eq!(format_compact_count(62_400), "62.4k");
        assert_eq!(format_compact_count(999_949), "999.9k");
        // Rounding up to 1000.0k moves to the next unit.
        assert_eq!(format_compact_count(999_950), "1.0M");
        assert_eq!(format_compact_count(20_500_000), "20.5M");
        assert_eq!(format_compact_count(126_779_858), "126.8M");
        assert_eq!(format_compact_count(437_501_637), "437.5M");
        assert_eq!(format_compact_count(999_950_000), "1.00B");
        assert_eq!(format_compact_count(1_706_902_724), "1.71B");
        assert_eq!(format_compact_count(17_069_027_240), "17.1B");
        assert_eq!(format_compact_count(u64::MAX), "18446744074B");
    }

    #[test]
    fn only_full_hashes_are_shortened() {
        let hash = format!("0x{}", "ab12".repeat(15) + "cdef");
        for ascii in [false, true] {
            assert_eq!(shorten_hash(&hash, ascii), "0xab12..cdef");
            assert_eq!(shorten_hash(&hash[2..], ascii), "0xab12..cdef");
            let mut written = String::new();
            write_short_hash(&mut written, &hash, ascii).unwrap();
            assert_eq!(written, "0xab12..cdef");
        }
        // Upper or mixed case reads as `ShortRoot` writes the same root.
        for hash in [
            format!("0x{}", "AB12".repeat(15) + "CDEF"),
            format!("0X{}", "Ab12".repeat(15) + "cDeF"),
            "aB12".repeat(15) + "CdEf",
        ] {
            assert_eq!(shorten_hash(&hash, false), "0xab12..cdef", "{hash}");
            let mut written = String::new();
            write_short_hash(&mut written, &hash, true).unwrap();
            assert_eq!(written, "0xab12..cdef", "{hash}");
        }
        assert_eq!(shorten_hash("0x1234", false), "0x1234");
        assert_eq!(shorten_hash("0x1234..abcd", false), "0x1234..abcd");
        let not_hex = format!("0x{}", "zz".repeat(32));
        assert_eq!(shorten_hash(&not_hex, false), not_hex.as_str());
    }

    #[test]
    fn progress_bars_clamp() {
        assert_eq!(render_progress_bar(50.0, 10, false), "█████░░░░░");
        assert_eq!(render_progress_bar(50.0, 4, true), "##--");
        assert_eq!(render_progress_bar(150.0, 3, true), "###");
        assert_eq!(render_progress_bar(-5.0, 3, true), "---");
        assert_eq!(render_progress_bar(f64::NAN, 3, true), "---");
    }

    #[test]
    fn sparkline_keeps_missing_samples_distinct_from_zero() {
        let samples = [Some(0.0), None, Some(10.0), Some(5.0)];
        assert_eq!(render_sparkline(&samples, false), "▁·█▅");
        assert_eq!(render_sparkline(&samples, true), ". %+");
        // Some(0.0) is the lowest bar, not the missing marker.
        let zero_vs_missing = render_sparkline(&[Some(0.0), None, Some(1.0)], false);
        assert_eq!(zero_vs_missing, "▁·█");
        assert_eq!(render_sparkline(&[None, None], false), "··");
        assert_eq!(render_sparkline(&[Some(3.0), Some(3.0)], false), "▅▅");
    }

    #[test]
    fn terminal_width_is_cached_and_positive() {
        install_sigwinch_handler();
        let first = terminal_width();
        assert!(first > 0);
        assert_eq!(terminal_width(), first);
    }

    #[test]
    fn rfc3339_times_parse_back_to_what_was_written() {
        for secs in [0u64, 951_782_400, 1_781_000_000, 4_102_444_799] {
            for millis in [0u64, 7, 999] {
                let time = UNIX_EPOCH + std::time::Duration::from_millis(secs * 1_000 + millis);
                let text = format_utc_rfc3339(time);
                assert_eq!(UtcDateTime::parse_rfc3339(&text), Some(time), "{text}");
            }
        }
        assert_eq!(
            UtcDateTime::parse_rfc3339("1970-01-01T00:00:01Z"),
            Some(UNIX_EPOCH + std::time::Duration::from_secs(1))
        );
        for bad in [
            "",
            "2026-12-14T18:25:01.000",
            "2026-12-14T18:25:01.000+00:00",
            "2026-13-14T18:25:01Z",
            "2026-12-14T24:25:01Z",
            "2026-12-14 18:25:01Z",
            "26-12-14T18:25:01Z",
            "2026-12-14T18:25:01.Z",
            "2026-12-14T18:25:01.0000000001Z",
            "1969-12-31T23:59:59Z",
            "2026-12-14T18:25:+1Z",
        ] {
            assert_eq!(UtcDateTime::parse_rfc3339(bad), None, "{bad}");
        }
    }
}
