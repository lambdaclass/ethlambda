//! Small parsers shared by the command-line options.

use std::time::Duration;

use anyhow::{Context, Result};
use tokio::time::Instant;

/// The longest duration any option accepts: a week. Refusing longer ones when parsing
/// keeps every deadline built from them (`Instant + Duration`) far from overflowing.
pub const MAX_DURATION: Duration = Duration::from_secs(7 * 24 * 3600);

/// `from + after`, or an error rather than the panic `Instant + Duration` gives on
/// overflow.
pub fn deadline(from: Instant, after: Duration) -> Result<Instant> {
    from.checked_add(after)
        .with_context(|| format!("a deadline {after:?} away cannot be represented"))
}

/// Parses `500ms`, `15s`, `2m` or a bare number of seconds (`1.5`), up to
/// [`MAX_DURATION`].
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let (number, scale) = if let Some(n) = text.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = text.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = text.strip_suffix('m') {
        (n, 60.0)
    } else if let Some(n) = text.strip_suffix('h') {
        (n, 3600.0)
    } else {
        (text, 1.0)
    };
    let value: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {text:?}; use e.g. 500ms, 15s, 2m"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("invalid duration {text:?}"));
    }
    let duration = Duration::try_from_secs_f64(value * scale)
        .map_err(|_| format!("invalid duration {text:?}"))?;
    if duration > MAX_DURATION {
        return Err(format!(
            "duration {text:?} is longer than the {}h limit",
            MAX_DURATION.as_secs() / 3600
        ));
    }
    Ok(duration)
}

/// Parses one positive rate (requests per second).
pub fn parse_rate(text: &str) -> Result<f64, String> {
    let rate: f64 = text
        .trim()
        .parse()
        .map_err(|_| format!("invalid rate {text:?}"))?;
    if !(rate.is_finite() && rate > 0.0) {
        return Err(format!("rates must be positive, got {text}"));
    }
    Ok(rate)
}

/// Parses one positive integer.
pub fn parse_count(text: &str) -> Result<usize, String> {
    match text.trim().parse::<usize>() {
        Ok(count) if count > 0 => Ok(count),
        _ => Err(format!("expected a positive integer, got {text:?}")),
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("1.5").unwrap(), Duration::from_millis(1500));
        assert!(parse_duration("fast").is_err());
        assert!(parse_duration("-1s").is_err());
        assert_eq!(parse_duration("-0").unwrap(), Duration::ZERO);
        // Non-finite, overflowing and past-the-limit values are refused, not a panic.
        for text in ["nan", "inf", "-inf", "1e300", "1e300h", "169h", "604801"] {
            assert!(parse_duration(text).is_err(), "{text}");
        }
        assert_eq!(parse_duration("168h").unwrap(), MAX_DURATION);
    }

    #[test]
    fn deadlines_never_overflow() {
        let now = Instant::now();
        assert_eq!(
            deadline(now, Duration::from_secs(1)).unwrap(),
            now + Duration::from_secs(1)
        );
        assert!(deadline(now, Duration::MAX).is_err());
    }

    #[test]
    fn rates_and_counts() {
        assert_eq!(parse_rate(" 20").unwrap(), 20.0);
        assert!(parse_rate("0").is_err());
        assert!(parse_rate("x").is_err());
        assert!(parse_rate("inf").is_err());
        assert_eq!(parse_count("50").unwrap(), 50);
        assert!(parse_count("0").is_err());
        assert!(parse_count("-1").is_err());
    }
}
