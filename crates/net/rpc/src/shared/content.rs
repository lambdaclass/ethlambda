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
///
/// The header is split into media ranges at `,`, and each range into its
/// parameters at `;`, only where they stand outside a quoted string
/// ([`split_unquoted`]): a parameter value such as `profile="a;q=0,b"` is one
/// value, not a weight or another range.
///
/// A media range's weight is its first parameter named `q` (in either case),
/// `1` without one. It must be written `q=` and a `qvalue` as RFC 9110
/// (12.4.2) has them ([`parse_qvalue`]); any other, out of range or malformed
/// alike (`q=2`, `q=+0.5`, `q =0`, a bare `q`), weighs the range `0`, a
/// refusal of the types it names, rather than being passed over for a later
/// `q` or the default `1`: a weight a client wrote is never read as more
/// acceptance than it could have meant. So does a quoted string left open,
/// which takes in the rest of the header: the range it opens in weighs `0`,
/// and nothing after it is read as a range.
fn acceptances(accept: &str) -> (Acceptance, Acceptance) {
    let mut json = Acceptance::default();
    let mut ssz = Acceptance::default();
    let (entries, left_open) = split_unquoted(accept, ',');
    let last = entries.len() - 1;
    for (position, entry) in entries.into_iter().enumerate() {
        let mut parts = split_unquoted(entry, ';').0.into_iter();
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if media.is_empty() {
            continue;
        }
        let weight = if left_open && position == last {
            0.0
        } else {
            parts
                .map(str::trim)
                .find(|parameter| {
                    let name = parameter.split('=').next().unwrap_or("");
                    name.trim().eq_ignore_ascii_case("q")
                })
                .map_or(1.0, |parameter| {
                    parameter
                        .strip_prefix("q=")
                        .or_else(|| parameter.strip_prefix("Q="))
                        .and_then(parse_qvalue)
                        .unwrap_or(0.0)
                })
        };
        json.consider(&media, "application/json", weight, position);
        ssz.consider(&media, crate::SSZ_CONTENT_TYPE, weight, position);
    }
    (json, ssz)
}

/// `text` split at every `delimiter` that stands outside a quoted string, as
/// RFC 9110 (5.6.4) writes one: a `"` opens it and the next unescaped `"`
/// closes it, and inside it a `\` makes the character after it part of the
/// string, a `"` or a `\` included. Also whether the last piece ends inside a
/// quoted string left open. Always at least one piece.
fn split_unquoted(text: &str, delimiter: char) -> (Vec<&str>, bool) {
    let mut pieces = Vec::new();
    let mut start = 0;
    let (mut quoted, mut escaped) = (false, false);
    for (at, character) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if !quoted && character == delimiter {
            pieces.push(&text[start..at]);
            start = at + character.len_utf8();
        }
    }
    pieces.push(&text[start..]);
    (pieces, quoted)
}

/// A weight written as RFC 9110 (12.4.2) has it, `qvalue = ( "0" [ "."
/// 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`, or `None`: no sign, exponent,
/// padding, leading dot or fourth decimal, and nothing above `1`.
fn parse_qvalue(text: &str) -> Option<f32> {
    let (whole, decimals) = text.split_once('.').unwrap_or((text, ""));
    if decimals.len() > 3 || !decimals.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    match whole {
        "0" => {
            let thousandths = decimals
                .bytes()
                .chain(std::iter::repeat(b'0'))
                .take(3)
                .fold(0u16, |value, digit| value * 10 + u16::from(digit - b'0'));
            Some(f32::from(thousandths) / 1000.0)
        }
        "1" if decimals.bytes().all(|digit| digit == b'0') => Some(1.0),
        _ => None,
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

    /// A weight is read as RFC 9110 writes a `qvalue`. One written any other
    /// way, out of range or malformed, weighs its range `0` and so refuses
    /// the types it names, where reading it as `1` (the default, or a clamp)
    /// would accept them; a later `q` on the same range changes nothing.
    #[test]
    fn a_malformed_weight_refuses_its_range() {
        for (weight, expected) in [
            ("0", 0.0),
            ("0.", 0.0),
            ("0.000", 0.0),
            ("0.5", 0.5),
            ("0.25", 0.25),
            ("0.125", 0.125),
            ("1", 1.0),
            ("1.", 1.0),
            ("1.0", 1.0),
            ("1.000", 1.0),
        ] {
            assert_eq!(parse_qvalue(weight), Some(expected), "{weight}");
        }
        for weight in [
            "", "2", "1.5", "1.001", "-0", "-1", "+0.5", "+1", ".5", "0.1234", "00.5", "01", "1e0",
            "0e0", "inf", "NaN", "0x1", " 0.5", "0.5 ", "0,5", "0.5.5", "１",
        ] {
            assert_eq!(parse_qvalue(weight), None, "{weight:?}");
        }
        for refused in [
            "application/json;q=2",
            "application/json;q=1.5",
            "application/json;q=+1",
            "application/json;q=-1",
            "application/json;q=1e0",
            "application/json;q=inf",
            "application/json;q=NaN",
            "application/json;q=abc",
            "application/json;q=",
            "application/json;q=0.5x",
            "application/json;q= 1",
            "application/json;q =1",
            "application/json;q",
            "application/json;Q=two",
            "application/json;q=oops;q=1",
            "application/json;q=oops, */*",
            "*/*;q=1.5",
            "application/*;q=-0.5",
        ] {
            assert!(!accepts_json(Some(refused)), "{refused}");
        }
        for (accept, expected) in [
            (
                "application/json;q=oops, application/octet-stream",
                Some(Encoding::Ssz),
            ),
            (
                "application/octet-stream;q=9, application/json",
                Some(Encoding::Json),
            ),
            (
                "application/octet-stream;q=1e0, */*;q=0.1",
                Some(Encoding::Json),
            ),
            (
                "application/json;Q=0.5, application/octet-stream;q=0.4",
                Some(Encoding::Json),
            ),
            ("application/octet-stream;q=2", None),
        ] {
            assert_eq!(Encoding::negotiate(Some(accept)), expected, "{accept}");
        }
        for accepted in [
            "application/json;q=1",
            "application/json;Q=0.001",
            "application/json; q=1.000",
            "application/json;charset=utf-8;q=0.5",
        ] {
            assert!(accepts_json(Some(accepted)), "{accepted}");
        }
    }

    /// `,` and `;` inside a quoted parameter value (RFC 9110, 5.6.4) split
    /// nothing: the value, `\"` and `\\` escapes included, belongs to its
    /// range, so a `q` or a type written inside it is neither a weight nor a
    /// range. A quoted string left open weighs the range it opens in `0` and
    /// hides the rest of the header. A malformed weight outside quotes still
    /// refuses its range.
    #[test]
    fn delimiters_inside_a_quoted_string_split_nothing() {
        for (accept, expected) in [
            (
                r#"application/json;profile="a;q=x", */*;q=0.5"#,
                Some(Encoding::Json),
            ),
            (
                r#"application/json;profile="a,b;q=0", */*;q=0.5"#,
                Some(Encoding::Json),
            ),
            (
                r#"application/json;profile="a\";q=x""#,
                Some(Encoding::Json),
            ),
            (
                r#"application/json;profile="a\\";q=0, application/octet-stream;q=0.5"#,
                Some(Encoding::Ssz),
            ),
            (
                r#"*/*;q=0.5, text/plain;note="x,application/json;q=0""#,
                Some(Encoding::Json),
            ),
            (r#"text/html;note="x, application/json, y""#, None),
            (r#"application/json;profile="a;q=1"#, None),
            (
                r#"application/octet-stream;q=0.5, application/json;p="x"#,
                Some(Encoding::Ssz),
            ),
            (r#"application/json;p="x, application/octet-stream"#, None),
            ("application/json;q=x", None),
        ] {
            assert_eq!(Encoding::negotiate(Some(accept)), expected, "{accept}");
            assert_eq!(
                accepts_json(Some(accept)),
                expected == Some(Encoding::Json),
                "{accept}"
            );
        }
        assert_eq!(
            split_unquoted(r#"a;b="c;d\";e";f"#, ';'),
            (vec!["a", r#"b="c;d\";e""#, "f"], false)
        );
        assert_eq!(
            split_unquoted(r#"a,"b,c"#, ','),
            (vec!["a", r#""b,c"#], true)
        );
    }

    #[test]
    fn a_wildcard_is_json_and_an_unknown_type_is_nothing() {
        assert_eq!(Encoding::negotiate(Some("*/*")), Some(Encoding::Json));
        assert_eq!(Encoding::negotiate(Some("text/html")), None);
    }
}
