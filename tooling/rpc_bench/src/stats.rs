//! Per-variant counters, latency histograms and the eligibility rule.
//!
//! Three latencies are kept for each usable response, at microsecond precision:
//! - *service*: from the moment the request is handed to the connection to the end of
//!   the response body (`body_complete - actual_send`);
//! - *corrected*: from the request's intended send time to the end of the body
//!   (`body_complete - intended_send`), which also counts time spent waiting behind
//!   earlier requests (see [`crate::schedule`]);
//! - *TTFB*: from the actual send to the response head.
//!
//! Only usable responses enter the histograms, so fast error paths cannot make latency
//! look better. A response is usable when it is a 2xx in the requested encoding, has
//! the expected shape and count, and (with parity checks on) matches its fingerprint;
//! everything else is counted apart. Timeouts and requests never sent before the drain
//! deadline are added to the corrected histogram at the time they had waited, so its
//! upper percentiles are then lower bounds.
//!
//! *Usable-success RPS* is usable responses per second of the step's send window: from
//! its start until the last request was handed to a connection, and never shorter than
//! the schedule. A node that keeps up is sent to on time however long each answer takes
//! (that cost shows in the latencies); one that falls behind ties up every worker, so
//! requests leave late and the window, and with it the rate's denominator, grows. A step
//! is [`Eligibility::eligible`] for a head-to-head comparison only with zero errors of
//! any kind, zero timeouts and unsent requests, zero parity mismatches, and a usable RPS
//! of at least [`ELIGIBLE_RPS_FRACTION`] of the offered rate.

use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};

/// Highest latency a histogram tracks, in microseconds (one hour); larger values are
/// clamped.
const MAX_TRACKED_US: u64 = 3_600_000_000;
const MAX_SAMPLES: usize = 5;

/// Fraction of the offered rate a step must deliver as usable responses.
pub const ELIGIBLE_RPS_FRACTION: f64 = 0.9;

/// How one 2xx response was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The requested encoding, the expected shape and count, and the fingerprint (when
    /// checked) all match.
    Usable,
    /// A well-formed answer with no data where data was expected.
    Empty,
    /// `Content-Type` is not the requested encoding, or `Eth-Consensus-Version` is
    /// missing or names another fork.
    ContentMismatch,
    /// The response came back over another HTTP version than the transport's.
    ProtocolMismatch,
    /// The body is not the expected shape.
    Malformed,
    /// Usable on its face, but differs from the harvest-time fingerprint.
    ParityMismatch,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Requests scheduled during the run.
    pub scheduled: u64,
    /// Requests handed to a connection.
    pub sent: u64,
    /// Responses with a 2xx status.
    pub http_ok: u64,
    /// Responses with any other status.
    pub http_err: u64,
    /// Usable responses (see [`Outcome::Usable`]).
    pub usable: u64,
    pub empty: u64,
    pub content_mismatch: u64,
    pub protocol_mismatch: u64,
    pub malformed: u64,
    /// Responses that differ from the harvest-time fingerprint (with parity checks on).
    pub parity_mismatch: u64,
    /// No complete response within the request timeout.
    pub timeout_err: u64,
    /// Connection or protocol failures.
    pub transport_err: u64,
    /// Scheduled but not sent before the drain deadline.
    pub unfinished: u64,
}

impl Counters {
    pub fn add(&mut self, other: &Counters) {
        self.scheduled += other.scheduled;
        self.sent += other.sent;
        self.http_ok += other.http_ok;
        self.http_err += other.http_err;
        self.usable += other.usable;
        self.empty += other.empty;
        self.content_mismatch += other.content_mismatch;
        self.protocol_mismatch += other.protocol_mismatch;
        self.malformed += other.malformed;
        self.parity_mismatch += other.parity_mismatch;
        self.timeout_err += other.timeout_err;
        self.transport_err += other.transport_err;
        self.unfinished += other.unfinished;
    }

    /// Answered requests that are not usable: HTTP, content, shape and parity failures.
    pub fn errors(&self) -> u64 {
        self.http_err
            + self.empty
            + self.content_mismatch
            + self.protocol_mismatch
            + self.malformed
            + self.parity_mismatch
            + self.transport_err
    }

    /// Requests that did not end in a usable result.
    pub fn failed(&self) -> u64 {
        self.errors() + self.timeout_err + self.unfinished
    }

    /// Failed requests as a fraction of scheduled ones.
    pub fn error_rate(&self) -> f64 {
        if self.scheduled == 0 {
            0.0
        } else {
            self.failed() as f64 / self.scheduled as f64
        }
    }

    /// Requests that got any response or definite failure (everything but unfinished).
    pub fn completed(&self) -> u64 {
        self.http_ok + self.http_err + self.timeout_err + self.transport_err
    }
}

/// Percentiles of one histogram, in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: u64,
    pub mean: f64,
    pub p50: u64,
    pub p90: u64,
    pub p95: u64,
    pub p99: u64,
    pub p999: u64,
    pub max: u64,
}

impl LatencySummary {
    pub fn of(histogram: &Histogram<u64>) -> Self {
        if histogram.is_empty() {
            return Self::default();
        }
        Self {
            count: histogram.len(),
            mean: histogram.mean(),
            p50: histogram.value_at_quantile(0.50),
            p90: histogram.value_at_quantile(0.90),
            p95: histogram.value_at_quantile(0.95),
            p99: histogram.value_at_quantile(0.99),
            p999: histogram.value_at_quantile(0.999),
            max: histogram.max(),
        }
    }
}

pub fn new_histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, MAX_TRACKED_US, 3).expect("constant histogram bounds are valid")
}

/// Latencies of one answered request, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub service_us: u64,
    pub corrected_us: u64,
    pub ttfb_us: u64,
}

/// Everything recorded for one variant during one run.
#[derive(Debug, Clone)]
pub struct Recorder {
    pub service: Histogram<u64>,
    pub corrected: Histogram<u64>,
    pub ttfb: Histogram<u64>,
    pub counters: Counters,
    pub bytes: u64,
    pub error_samples: Vec<String>,
    pub parity_samples: Vec<String>,
}

impl Default for Recorder {
    fn default() -> Self {
        Self {
            service: new_histogram(),
            corrected: new_histogram(),
            ttfb: new_histogram(),
            counters: Counters::default(),
            bytes: 0,
            error_samples: Vec::new(),
            parity_samples: Vec::new(),
        }
    }
}

fn push_sample(samples: &mut Vec<String>, sample: impl FnOnce() -> String) {
    if samples.len() < MAX_SAMPLES {
        let sample = sample();
        if !samples.contains(&sample) {
            samples.push(sample);
        }
    }
}

impl Recorder {
    /// An HTTP response arrived. `outcome` is only read for a 2xx status; `sample`
    /// describes a failure and is only called for one.
    pub fn reply(
        &mut self,
        status: u16,
        outcome: Outcome,
        timing: Timing,
        bytes: usize,
        sample: impl FnOnce() -> String,
    ) {
        self.counters.sent += 1;
        self.bytes += bytes as u64;
        if !(200..300).contains(&status) {
            self.counters.http_err += 1;
            push_sample(&mut self.error_samples, || {
                format!("HTTP {status}: {}", sample())
            });
            return;
        }
        self.counters.http_ok += 1;
        let label = match outcome {
            Outcome::Usable => {
                self.counters.usable += 1;
                self.service.saturating_record(timing.service_us.max(1));
                self.corrected.saturating_record(timing.corrected_us.max(1));
                self.ttfb.saturating_record(timing.ttfb_us.max(1));
                return;
            }
            Outcome::Empty => {
                self.counters.empty += 1;
                "empty"
            }
            Outcome::ContentMismatch => {
                self.counters.content_mismatch += 1;
                "content"
            }
            Outcome::ProtocolMismatch => {
                self.counters.protocol_mismatch += 1;
                "protocol"
            }
            Outcome::Malformed => {
                self.counters.malformed += 1;
                "malformed"
            }
            Outcome::ParityMismatch => {
                self.counters.parity_mismatch += 1;
                push_sample(&mut self.parity_samples, sample);
                return;
            }
        };
        push_sample(&mut self.error_samples, || format!("{label}: {}", sample()));
    }

    pub fn timeout(&mut self, corrected_us: u64) {
        self.counters.sent += 1;
        self.counters.timeout_err += 1;
        self.corrected.saturating_record(corrected_us.max(1));
        push_sample(&mut self.error_samples, || "timeout".to_string());
    }

    pub fn transport_error(&mut self, message: impl FnOnce() -> String) {
        self.counters.sent += 1;
        self.counters.transport_err += 1;
        push_sample(&mut self.error_samples, || {
            format!("transport: {}", message())
        });
    }

    pub fn unfinished(&mut self, corrected_us: u64) {
        self.counters.unfinished += 1;
        self.corrected.saturating_record(corrected_us.max(1));
    }

    pub fn merge(&mut self, other: &Recorder) {
        // All histograms share the same bounds, so adding cannot fail.
        let _ = self.service.add(&other.service);
        let _ = self.corrected.add(&other.corrected);
        let _ = self.ttfb.add(&other.ttfb);
        self.counters.add(&other.counters);
        self.bytes += other.bytes;
        for sample in &other.error_samples {
            push_sample(&mut self.error_samples, || sample.clone());
        }
        for sample in &other.parity_samples {
            push_sample(&mut self.parity_samples, || sample.clone());
        }
    }

    /// `offered_rps` is the rate the schedule sent at; `window_s` the time per-second
    /// rates are measured over (see the module docs).
    pub fn report(
        &self,
        name: &str,
        encoding: &str,
        offered_rps: f64,
        window_s: f64,
    ) -> VariantReport {
        let per_second = |n: u64| {
            if window_s > 0.0 {
                n as f64 / window_s
            } else {
                0.0
            }
        };
        let usable_rps = per_second(self.counters.usable);
        VariantReport {
            name: name.to_string(),
            encoding: encoding.to_string(),
            counters: self.counters,
            offered_rps,
            achieved_rps: per_second(self.counters.completed()),
            usable_rps,
            bytes: self.bytes,
            bytes_per_sec: per_second(self.bytes),
            error_rate: self.counters.error_rate(),
            service_us: LatencySummary::of(&self.service),
            corrected_us: LatencySummary::of(&self.corrected),
            ttfb_us: LatencySummary::of(&self.ttfb),
            corrected_is_lower_bound: self.counters.timeout_err + self.counters.unfinished > 0,
            eligibility: Eligibility::judge(&self.counters, offered_rps, usable_rps),
            error_samples: self.error_samples.clone(),
            parity_samples: self.parity_samples.clone(),
        }
    }
}

/// Whether a step may enter a head-to-head comparison, and why not.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Eligibility {
    pub eligible: bool,
    pub reasons: Vec<String>,
}

impl Eligibility {
    pub fn judge(counters: &Counters, offered_rps: f64, usable_rps: f64) -> Self {
        let mut reasons = Vec::new();
        if counters.scheduled == 0 {
            reasons.push("nothing was scheduled".to_string());
        }
        let errors = counters.errors() - counters.parity_mismatch;
        if errors > 0 {
            reasons.push(format!("{errors} errors"));
        }
        if counters.timeout_err > 0 {
            reasons.push(format!("{} timeouts", counters.timeout_err));
        }
        if counters.unfinished > 0 {
            reasons.push(format!("{} unsent", counters.unfinished));
        }
        if counters.parity_mismatch > 0 {
            reasons.push(format!("{} parity mismatches", counters.parity_mismatch));
        }
        if offered_rps > 0.0 && usable_rps < ELIGIBLE_RPS_FRACTION * offered_rps {
            reasons.push(format!(
                "usable {usable_rps:.2} rps < {:.0}% of offered {offered_rps:.2} rps",
                ELIGIBLE_RPS_FRACTION * 100.0
            ));
        }
        Self {
            eligible: reasons.is_empty(),
            reasons,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantReport {
    pub name: String,
    /// `json`, `ssz`, or `mixed` for totals over both.
    pub encoding: String,
    pub counters: Counters,
    /// The rate the schedule offered.
    pub offered_rps: f64,
    /// Responses and definite failures per second of the send window.
    pub achieved_rps: f64,
    /// Usable responses per second of the send window: the throughput eligibility
    /// reads.
    pub usable_rps: f64,
    pub bytes: u64,
    pub bytes_per_sec: f64,
    pub error_rate: f64,
    pub service_us: LatencySummary,
    pub corrected_us: LatencySummary,
    pub ttfb_us: LatencySummary,
    /// True when timeouts or unsent requests were folded into the corrected histogram.
    pub corrected_is_lower_bound: bool,
    pub eligibility: Eligibility,
    pub error_samples: Vec<String>,
    pub parity_samples: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timing(service_us: u64, corrected_us: u64) -> Timing {
        Timing {
            service_us,
            corrected_us,
            ttfb_us: service_us / 2,
        }
    }

    #[test]
    fn coordinated_omission_shows_in_corrected_latency_only() {
        // 1000 requests scheduled 1 ms apart against a server that answers in 100 us,
        // except for one 500 ms stall at request 500. A closed-loop client would send
        // nothing during the stall; the open-loop schedule keeps "sending", so every
        // request intended during the stall waits for it.
        let mut recorder = Recorder::default();
        let service_us = 100;
        let stall_start_us = 500_000;
        let stall_end_us = 1_000_000;
        for i in 0..1000u64 {
            let intended_us = i * 1000;
            let service = if intended_us == stall_start_us {
                stall_end_us - stall_start_us
            } else {
                service_us
            };
            let start = if intended_us > stall_start_us && intended_us < stall_end_us {
                stall_end_us
            } else {
                intended_us
            };
            let done = start + service;
            recorder.reply(
                200,
                Outcome::Usable,
                timing(service, done - intended_us),
                10,
                String::new,
            );
        }
        recorder.counters.scheduled = 1000;
        let report = recorder.report("x", "json", 1000.0, 1.0);
        assert_eq!(report.counters.usable, 1000);
        assert!(
            report.service_us.p99 <= 101,
            "service p99 {}",
            report.service_us.p99
        );
        assert!(report.service_us.max >= 499_000);
        assert!(
            report.corrected_us.p50 <= 101,
            "corrected p50 {}",
            report.corrected_us.p50
        );
        assert!(
            report.corrected_us.p90 >= 350_000,
            "corrected p90 {}",
            report.corrected_us.p90
        );
        assert!(
            report.corrected_us.p99 >= 490_000,
            "corrected p99 {}",
            report.corrected_us.p99
        );
        assert!(!report.corrected_is_lower_bound);
        assert!(report.eligibility.eligible, "{:?}", report.eligibility);
    }

    #[test]
    fn only_usable_results_enter_the_histograms_and_the_usable_rate() {
        let mut recorder = Recorder::default();
        recorder.reply(200, Outcome::Usable, timing(50, 60), 100, String::new);
        recorder.reply(200, Outcome::Empty, timing(5, 6), 2, || "data: []".into());
        recorder.reply(200, Outcome::ContentMismatch, timing(5, 6), 40, || {
            "application/json for ssz".into()
        });
        recorder.reply(200, Outcome::Malformed, timing(5, 6), 3, || "<html>".into());
        recorder.reply(200, Outcome::ParityMismatch, timing(5, 6), 7, || {
            "expected aa, got bb".into()
        });
        recorder.reply(503, Outcome::Usable, timing(5, 6), 3, || "busy".into());
        recorder.reply(200, Outcome::ProtocolMismatch, timing(5, 6), 1, || {
            "HTTP/1.1".into()
        });
        recorder.transport_error(|| "connection reset".to_string());
        recorder.timeout(30_000_000);
        recorder.unfinished(31_000_000);
        recorder.counters.scheduled = 10;
        let report = recorder.report("x", "ssz", 5.0, 2.0);
        let c = report.counters;
        assert_eq!((c.sent, c.http_ok, c.http_err), (9, 6, 1));
        assert_eq!(
            (c.usable, c.empty, c.content_mismatch, c.malformed),
            (1, 1, 1, 1)
        );
        assert_eq!((c.parity_mismatch, c.protocol_mismatch), (1, 1));
        assert_eq!((c.timeout_err, c.transport_err, c.unfinished), (1, 1, 1));
        assert_eq!(c.errors(), 7);
        assert_eq!(c.failed(), 9);
        assert!((report.error_rate - 9.0 / 10.0).abs() < 1e-12);
        assert_eq!(report.service_us.count, 1);
        assert_eq!(report.ttfb_us.count, 1);
        // The usable result plus the timeout and the unsent request.
        assert_eq!(report.corrected_us.count, 3);
        assert!(report.corrected_is_lower_bound);
        assert_eq!(report.bytes, 156);
        // A parity mismatch is a 2xx but never usable.
        assert_eq!(report.usable_rps, 0.5);
        assert!(report.achieved_rps > report.usable_rps);
        assert!(report.error_samples.iter().any(|s| s == "HTTP 503: busy"));
        assert_eq!(report.error_samples.len(), MAX_SAMPLES);
        assert_eq!(report.parity_samples, vec!["expected aa, got bb"]);
        assert!(!report.eligibility.eligible);
        assert_eq!(
            report.eligibility.reasons.len(),
            5,
            "{:?}",
            report.eligibility
        );
    }

    #[test]
    fn eligibility_needs_the_usable_rate_not_the_response_rate() {
        // Every request answered 200 in time, but a tenth of them failed the
        // fingerprint: achieved RPS meets the offered rate, usable RPS does not.
        let mut recorder = Recorder::default();
        for i in 0..100 {
            let outcome = if i % 10 == 0 {
                Outcome::ParityMismatch
            } else {
                Outcome::Usable
            };
            recorder.reply(200, outcome, timing(10, 10), 1, || "x".into());
        }
        recorder.counters.scheduled = 100;
        let report = recorder.report("x", "json", 100.0, 1.0);
        assert_eq!(report.achieved_rps, 100.0);
        assert_eq!(report.usable_rps, 90.0);
        assert_eq!(
            report.eligibility.reasons,
            vec!["10 parity mismatches".to_string()]
        );

        // Clean but too slow: no errors, but only 80% of the offered rate came back.
        let mut slow = Recorder::default();
        for _ in 0..80 {
            slow.reply(200, Outcome::Usable, timing(10, 10), 1, String::new);
        }
        slow.counters.scheduled = 80;
        let report = slow.report("x", "json", 100.0, 1.0);
        assert!(!report.eligibility.eligible);
        assert!(report.eligibility.reasons[0].starts_with("usable 80.00 rps"));

        // Exactly at the threshold is eligible.
        let mut edge = Recorder::default();
        for _ in 0..90 {
            edge.reply(200, Outcome::Usable, timing(10, 10), 1, String::new);
        }
        edge.counters.scheduled = 90;
        assert!(edge.report("x", "json", 100.0, 1.0).eligibility.eligible);

        // Nothing scheduled is never eligible.
        assert!(
            !Recorder::default()
                .report("x", "json", 0.0, 1.0)
                .eligibility
                .eligible
        );
    }

    #[test]
    fn merging_adds_counts_and_histograms() {
        let mut a = Recorder::default();
        let mut b = Recorder::default();
        a.reply(200, Outcome::Usable, timing(10, 10), 1, String::new);
        b.reply(200, Outcome::Usable, timing(1000, 1000), 1, String::new);
        b.reply(200, Outcome::ParityMismatch, timing(1, 1), 1, || {
            "0xabc".to_string()
        });
        a.merge(&b);
        let report = a.report("x", "mixed", 3.0, 1.0);
        assert_eq!(report.counters.usable, 2);
        assert_eq!(report.counters.parity_mismatch, 1);
        assert_eq!(report.service_us.count, 2);
        assert_eq!(report.ttfb_us.count, 2);
        assert!(report.service_us.max >= 999);
        assert_eq!(report.parity_samples, vec!["0xabc".to_string()]);
    }

    #[test]
    fn huge_latencies_are_clamped_not_dropped() {
        let mut recorder = Recorder::default();
        let huge = Timing {
            service_us: u64::MAX,
            corrected_us: u64::MAX,
            ttfb_us: u64::MAX,
        };
        recorder.reply(200, Outcome::Usable, huge, 1, String::new);
        assert_eq!(recorder.service.len(), 1);
        assert_eq!(recorder.ttfb.len(), 1);
    }
}
