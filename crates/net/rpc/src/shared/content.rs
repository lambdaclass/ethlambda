//! What a response is encoded as, and how it says so.
//!
//! The Beacon API negotiates on `Accept`: JSON unless the caller asks for
//! `application/octet-stream`, and a `406` when the header accepts neither
//! (`crate::beacon::accepted_encoding`). The lean surface predates this and
//! defaults the other way on its two SSZ endpoints, so the default is the
//! caller's to pass rather than a constant here.

use std::borrow::Cow;

use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use ethlambda_types::beacon::fork::ForkName;

/// An `Accept` field line that is not visible ASCII, and so names no media
/// range a route could match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnreadableAccept;

/// A request's `Accept`, every field line of it: one line as it is, several
/// combined into one list joined by `, `, as RFC 9110 (5.3) combines repeated
/// list-valued fields, so a type named on any line is weighed. `None` when the
/// request has none. Any line that is not visible ASCII is an error rather
/// than skipped: reading it as absent would serve the default encoding to a
/// client whose header named something else.
pub(crate) fn accept_header(headers: &HeaderMap) -> Result<Option<Cow<'_, str>>, UnreadableAccept> {
    let mut lines = headers.get_all(header::ACCEPT).iter();
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    let first = first.to_str().map_err(|_| UnreadableAccept)?;
    let mut combined: Option<String> = None;
    for line in lines {
        let line = line.to_str().map_err(|_| UnreadableAccept)?;
        let joined = combined.get_or_insert_with(|| first.to_owned());
        joined.push_str(", ");
        joined.push_str(line);
    }
    Ok(Some(match combined {
        Some(joined) => Cow::Owned(joined),
        None => Cow::Borrowed(first),
    }))
}

/// Which encoding a response body carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Json,
    Ssz,
}

impl Encoding {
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

        let (json, ssz) = acceptances(accept);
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

/// Whether an `Accept` header lets a route answer JSON, weighed as
/// [`Encoding::negotiate`] weighs it: absent, or JSON's most specific range
/// (`application/json`, then `application/*`, then `*/*`) weighted above
/// zero. For a route that serves JSON only, whatever else the header prefers.
pub(crate) fn accepts_json(accept: Option<&str>) -> bool {
    accept.is_none_or(|accept| acceptances(accept).0.weight() > 0.0)
}

/// How an `Accept` header weighs JSON and SSZ, in that order.
fn acceptances(accept: &str) -> (Acceptance, Acceptance) {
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
        // A malformed or out-of-range weight reads as the nearest valid one;
        // NaN as a refusal.
        let weight = if weight.is_nan() {
            0.0
        } else {
            weight.clamp(0.0, 1.0)
        };
        json.consider(&media, "application/json", weight, position);
        ssz.consider(&media, crate::SSZ_CONTENT_TYPE, weight, position);
    }
    (json, ssz)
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
    response.headers_mut().insert(
        "eth-consensus-version",
        HeaderValue::from_static(fork.as_str()),
    );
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

    /// A JSON-only route serves JSON whenever the header weighs it above
    /// zero, even when it prefers SSZ, and refuses it otherwise.
    #[test]
    fn a_json_only_route_reads_json_s_own_weight() {
        for accepted in [
            None,
            Some("application/json"),
            Some("APPLICATION/JSON"),
            Some("*/*"),
            Some("application/*"),
            Some("application/octet-stream, application/json;q=0.1"),
        ] {
            assert!(accepts_json(accepted), "{accepted:?}");
        }
        for refused in [
            Some("application/octet-stream"),
            Some("application/json;q=0"),
            Some("application/json;q=0, application/octet-stream"),
            Some("text/html"),
        ] {
            assert!(!accepts_json(refused), "{refused:?}");
        }
    }

    #[test]
    fn no_accept_header_means_json() {
        assert_eq!(Encoding::negotiate(None), Some(Encoding::Json));
    }

    #[test]
    fn octet_stream_means_ssz() {
        assert_eq!(
            Encoding::negotiate(Some("application/octet-stream")),
            Some(Encoding::Ssz)
        );
    }

    #[test]
    fn a_q_weighted_header_picks_the_higher_weight() {
        // RFC 9110 lets a client list several types; the weights order them.
        assert_eq!(
            Encoding::negotiate(Some("application/json;q=0.9,application/octet-stream")),
            Some(Encoding::Ssz)
        );
        assert_eq!(
            Encoding::negotiate(Some("application/octet-stream;q=0.1,application/json")),
            Some(Encoding::Json)
        );
    }

    /// `q=0` refuses a type: SSZ weighted zero is never served, whatever else
    /// the header lists, and JSON weighted zero loses to SSZ. A header whose
    /// only acceptable type is refused accepts nothing.
    #[test]
    fn a_zero_weight_is_never_chosen() {
        assert_eq!(
            Encoding::negotiate(Some("application/octet-stream;q=0, */*")),
            Some(Encoding::Json)
        );
        assert_eq!(
            Encoding::negotiate(Some("application/octet-stream;q=0")),
            None
        );
        assert_eq!(
            Encoding::negotiate(Some("application/octet-stream; q=0, text/html")),
            None
        );
        assert_eq!(
            Encoding::negotiate(Some("application/json;q=0,application/octet-stream;q=0.5")),
            Some(Encoding::Ssz)
        );
    }

    /// Both types refused, or neither named: nothing acceptable, which a
    /// Beacon route answers with a `406`.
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
        }
    }

    /// Every `Accept` line counts, joined in order; a line that is not
    /// visible ASCII, wherever it is, makes the whole header unreadable.
    #[test]
    fn accept_is_read_from_every_field_line() {
        let headers = |lines: &[&[u8]]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(header::ACCEPT, HeaderValue::from_bytes(line).unwrap());
            }
            headers
        };
        assert_eq!(accept_header(&HeaderMap::new()), Ok(None));
        assert_eq!(
            accept_header(&headers(&[b"application/json"])),
            Ok(Some(Cow::Borrowed("application/json")))
        );
        assert_eq!(
            accept_header(&headers(&[
                b"text/html",
                b"application/octet-stream",
                b"*/*;q=0"
            ]))
            .unwrap()
            .as_deref(),
            Some("text/html, application/octet-stream, */*;q=0")
        );
        for lines in [
            &[b"application/json\xff".as_slice()][..],
            &[b"application/json".as_slice(), b"\xe9t\xe9"][..],
            &[b"caf\xc3\xa9".as_slice(), b"application/json"][..],
        ] {
            assert_eq!(accept_header(&headers(lines)), Err(UnreadableAccept));
        }
    }

    #[test]
    fn a_wildcard_is_json_and_an_unknown_type_is_nothing() {
        assert_eq!(Encoding::negotiate(Some("*/*")), Some(Encoding::Json));
        assert_eq!(Encoding::negotiate(Some("text/html")), None);
    }
}
