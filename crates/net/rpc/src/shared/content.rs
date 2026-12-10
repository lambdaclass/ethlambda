//! What a response is encoded as, and how it says so.
//!
//! The Beacon API negotiates on `Accept`: JSON unless the caller asks for
//! `application/octet-stream`, which is the same order lighthouse serves
//! (`beacon_node/http_api/src/lib.rs`, the `get_beacon_block` and
//! `get_debug_beacon_states` handlers). The lean surface predates this and
//! defaults the other way on its two SSZ endpoints, so the default is the
//! caller's to pass rather than a constant here.

use axum::{
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use ethlambda_types::beacon::fork::ForkName;

/// Which encoding a response body carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Json,
    Ssz,
}

impl Encoding {
    /// Read an `Accept` header, defaulting to JSON.
    ///
    /// [`Self::negotiate`]'s choice, or JSON where it finds none: a route that
    /// has no `406` of its own serves the encoding every consumer can read to
    /// a header it cannot satisfy, as it always has.
    pub(crate) fn from_accept(accept: Option<&str>) -> Self {
        Self::negotiate(accept).unwrap_or(Encoding::Json)
    }

    /// The encoding an `Accept` header asks for, or `None` when it accepts
    /// neither (RFC 9110, 12.5.1), which a route answers with a `406`.
    ///
    /// Each encoding is weighed by the most specific media range that names
    /// it: its own type, then `application/*`, then `*/*`. So
    /// `application/json;q=0, application/*` refuses JSON and accepts SSZ, and
    /// a type weighted `q=0` is refused even where a wildcard would accept
    /// it. The higher weight wins, ranked so that a client that accepts both
    /// but prefers one gets that one. On a tie the more specific range wins,
    /// then the one listed first, then JSON, so `*/*` alone is JSON. An absent
    /// header is JSON; one naming neither type, nor a wildcard covering them,
    /// accepts neither.
    pub(crate) fn negotiate(accept: Option<&str>) -> Option<Self> {
        let Some(accept) = accept else {
            return Some(Encoding::Json);
        };

        let mut json = Acceptance::default();
        let mut ssz = Acceptance::default();
        for (position, entry) in accept.split(',').enumerate() {
            let mut parts = entry.split(';');
            let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if media.is_empty() {
                continue;
            }
            let weight = parts
                .find_map(|p| {
                    let p = p.trim();
                    let value = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))?;
                    value.trim().parse::<f32>().ok()
                })
                .unwrap_or(1.0);
            // A malformed or out-of-range weight reads as the nearest valid
            // one; NaN as a refusal.
            let weight = if weight.is_nan() {
                0.0
            } else {
                weight.clamp(0.0, 1.0)
            };
            json.consider(&media, "application/json", weight, position);
            ssz.consider(&media, crate::SSZ_CONTENT_TYPE, weight, position);
        }

        let (json_weight, ssz_weight) = (json.weight(), ssz.weight());
        if json_weight <= 0.0 && ssz_weight <= 0.0 {
            return None;
        }
        let prefer_ssz =
            ssz_weight > json_weight || (ssz_weight == json_weight && ssz.ranks_before(&json));
        Some(if prefer_ssz {
            Encoding::Ssz
        } else {
            Encoding::Json
        })
    }
}

/// The most specific media range an `Accept` header names one type by.
#[derive(Debug, Default, Clone, Copy)]
struct Acceptance {
    /// How specific the range is: 3 for the type itself, 2 for its
    /// `type/*`, 1 for `*/*`, 0 when no range names it.
    specificity: u8,
    weight: f32,
    /// Where in the header the range is, for a tie.
    position: usize,
}

impl Acceptance {
    /// Take `media` (weighted `weight`, at `position`) as the range naming
    /// `media_type` if it names it at all and is at least as specific as the
    /// one held. Of two equally specific ranges the higher weight counts.
    fn consider(&mut self, media: &str, media_type: &str, weight: f32, position: usize) {
        let family = media_type.split('/').next().unwrap_or("");
        let specificity = if media == media_type {
            3
        } else if media.strip_suffix("/*") == Some(family) {
            2
        } else if media == "*/*" {
            1
        } else {
            return;
        };
        let replaces = specificity > self.specificity
            || (specificity == self.specificity && weight > self.weight);
        if replaces {
            *self = Self {
                specificity,
                weight,
                position,
            };
        }
    }

    /// The weight the header gives the type: `0` when no range names it.
    fn weight(&self) -> f32 {
        if self.specificity == 0 {
            0.0
        } else {
            self.weight
        }
    }

    /// Whether this type wins a tie in weight against `other`: named by a more
    /// specific range, or by one listed earlier.
    fn ranks_before(&self, other: &Self) -> bool {
        (self.specificity, std::cmp::Reverse(self.position))
            > (other.specificity, std::cmp::Reverse(other.position))
    }
}

/// Tag a response with the fork its body was encoded under.
///
/// Required on every response carrying a fork-versioned container, in both
/// encodings, so an SSZ caller can tell which container it just received.
pub(crate) fn with_consensus_version(mut response: Response, fork: ForkName) -> Response {
    if let Ok(value) = HeaderValue::from_str(fork.as_str()) {
        response
            .headers_mut()
            .insert("eth-consensus-version", value);
    }
    response
}

/// An SSZ body, with the content type the specification names for it.
pub(crate) fn ssz_response(bytes: Vec<u8>) -> Response {
    let mut response = bytes.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(crate::SSZ_CONTENT_TYPE),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_accept_header_means_json() {
        assert_eq!(Encoding::from_accept(None), Encoding::Json);
    }

    #[test]
    fn octet_stream_means_ssz() {
        assert_eq!(
            Encoding::from_accept(Some("application/octet-stream")),
            Encoding::Ssz
        );
    }

    #[test]
    fn a_q_weighted_header_picks_the_higher_weight() {
        // Lighthouse and the curl default both send lists; the spec orders by q.
        assert_eq!(
            Encoding::from_accept(Some("application/json;q=0.9,application/octet-stream")),
            Encoding::Ssz
        );
        assert_eq!(
            Encoding::from_accept(Some("application/octet-stream;q=0.1,application/json")),
            Encoding::Json
        );
    }

    /// `q=0` refuses a type: SSZ weighted zero is never served, whatever else
    /// the header lists, and JSON weighted zero loses to SSZ.
    #[test]
    fn a_zero_weight_is_never_chosen() {
        assert_eq!(
            Encoding::from_accept(Some("application/octet-stream;q=0")),
            Encoding::Json
        );
        assert_eq!(
            Encoding::from_accept(Some("application/octet-stream; q=0, text/html")),
            Encoding::Json
        );
        assert_eq!(
            Encoding::from_accept(Some("application/json;q=0,application/octet-stream;q=0.5")),
            Encoding::Ssz
        );
    }

    /// Both types refused, or neither named: nothing acceptable, which a route
    /// with a `406` answers with one and every other route as JSON.
    #[test]
    fn a_header_accepting_neither_type_negotiates_nothing() {
        for accept in [
            "application/json;q=0, application/octet-stream;q=0",
            "application/*;q=0",
            "*/*;q=0",
            "text/html",
            "application/json;q=0",
        ] {
            assert_eq!(Encoding::negotiate(Some(accept)), None, "{accept}");
            assert_eq!(
                Encoding::from_accept(Some(accept)),
                Encoding::Json,
                "{accept}"
            );
        }
        assert_eq!(Encoding::negotiate(None), Some(Encoding::Json));
    }

    /// The most specific range naming a type decides its weight, so a type
    /// refused by name stays refused under a wildcard that accepts its family.
    #[test]
    fn the_most_specific_range_decides_a_types_weight() {
        for (accept, expected) in [
            ("application/json;q=0, application/*;q=1", Encoding::Ssz),
            ("application/json;q=0, */*", Encoding::Ssz),
            (
                "application/octet-stream;q=0, application/*",
                Encoding::Json,
            ),
            ("application/*", Encoding::Json),
            ("application/octet-stream, */*", Encoding::Ssz),
            ("*/*, application/octet-stream", Encoding::Ssz),
            ("application/octet-stream, application/json", Encoding::Ssz),
            ("application/json, application/octet-stream", Encoding::Json),
            ("Application/Octet-Stream", Encoding::Ssz),
            (
                "application/json; charset=utf-8;q=0.5, application/octet-stream;q=0.4",
                Encoding::Json,
            ),
        ] {
            assert_eq!(
                Encoding::negotiate(Some(accept)),
                Some(expected),
                "{accept}"
            );
            assert_eq!(Encoding::from_accept(Some(accept)), expected, "{accept}");
        }
    }

    #[test]
    fn a_wildcard_or_unknown_type_falls_back_to_json() {
        assert_eq!(Encoding::from_accept(Some("*/*")), Encoding::Json);
        assert_eq!(Encoding::from_accept(Some("text/html")), Encoding::Json);
    }
}
