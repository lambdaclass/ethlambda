//! What a validator client and its beacon node tell each other so that the
//! `orbit` profile's records join across the two processes
//! (`spec/orbit.md`: a duty names the beacon node's proposal attempt and
//! publication, the attempt names the duty, and a published duty's
//! `published_at` is the publication's `invoked` point).
//!
//! Three ethlambda-private HTTP headers, each a compact JSON value in the
//! schema's own shapes, and none sent unless the duty is measured:
//!
//! - [`DUTY_HEADER`], on the validator client's `produceBlockV3` and
//!   `publishBlockV2` requests for a PQ block: the duty revision they serve.
//! - [`ATTEMPT_HEADER`], on the beacon node's `produceBlockV3` answer to a
//!   request that named a duty: the proposal attempt that built the block.
//! - [`PUBLICATION_HEADER`], on its `publishBlockV2` answer to one: the
//!   publication of the block and how the network answered it.
//!
//! A node that does not know them ignores them, and a client that finds none
//! in an answer reports what it reported before. Every value is checked
//! before it is used: one that does not parse, or names a reference or point
//! the schema would refuse, is ignored, never an error on the duty's path.

use serde::{Deserialize, Serialize};

use super::{Point, Reference};

/// The duty revision a request serves, sent by the validator client.
pub const DUTY_HEADER: &str = "ethlambda-orbit-duty";
/// The proposal attempt that built the answered block, sent by the beacon node.
pub const ATTEMPT_HEADER: &str = "ethlambda-orbit-proposal-attempt";
/// The publication of a submitted block, sent by the beacon node.
pub const PUBLICATION_HEADER: &str = "ethlambda-orbit-publication";

/// The schema's `duty_revision`: a duty and the revision of it being served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DutyRevision {
    pub duty: Reference,
    pub revision: u64,
}

impl DutyRevision {
    pub fn to_header(&self) -> String {
        serde_json::to_string(self).expect("plain fields serialize")
    }

    /// A header value naming a well-formed duty revision.
    pub fn parse(value: &str) -> Option<Self> {
        serde_json::from_str::<Self>(value)
            .ok()
            .filter(|revision| is_reference(&revision.duty))
    }
}

/// A proposal attempt's reference as [`ATTEMPT_HEADER`] carries it.
pub fn attempt_header(attempt: &Reference) -> String {
    serde_json::to_string(attempt).expect("plain fields serialize")
}

/// The attempt an [`ATTEMPT_HEADER`] value names, if it is well formed.
pub fn parse_attempt(value: &str) -> Option<Reference> {
    serde_json::from_str::<Reference>(value)
        .ok()
        .filter(is_reference)
}

/// How the network answered a publication, in the publication record's
/// `result.outcome` vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationOutcome {
    /// `publish` returned `Ok`.
    Accepted,
    /// `publish` refused a message it already held.
    DuplicateSuppressed,
    /// The publication failed, before or at the networking API.
    Failed,
    /// It closed without a result.
    Unknown,
}

/// What the beacon node's publication record says of a submitted block: its
/// reference, when the networking API was invoked (`None` when it never
/// was), and the result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationEvidence {
    pub publication: Reference,
    pub invoked: Option<Point>,
    pub outcome: PublicationOutcome,
}

impl PublicationEvidence {
    pub fn to_header(&self) -> String {
        serde_json::to_string(self).expect("plain fields serialize")
    }

    /// A header value naming a well-formed publication: its invocation, if
    /// any, read on the publishing process's own clock, and only an accepted
    /// publication without one ruled out (the API was invoked to accept it).
    pub fn parse(value: &str) -> Option<Self> {
        let evidence = serde_json::from_str::<Self>(value).ok()?;
        let invoked_ok = match &evidence.invoked {
            Some(point) => is_point(point) && point.process_id == evidence.publication.process_id,
            None => evidence.outcome != PublicationOutcome::Accepted,
        };
        (is_reference(&evidence.publication) && invoked_ok).then_some(evidence)
    }
}

/// The schema's `ref`: a UUID process ID and an ID of 1 to 256 bytes, which
/// a header value must also carry as visible ASCII.
fn is_reference(reference: &Reference) -> bool {
    is_process_id(&reference.process_id)
        && (1..=256).contains(&reference.id.len())
        && reference.id.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The schema's `time`: a UUID process ID and two decimal nanosecond counts
/// of at most 19 digits, without leading zeros.
fn is_point(point: &Point) -> bool {
    let is_ns = |ns: &str| {
        (1..=19).contains(&ns.len())
            && ns.bytes().all(|byte| byte.is_ascii_digit())
            && (ns == "0" || !ns.starts_with('0'))
    };
    is_process_id(&point.process_id) && is_ns(&point.unix_ns) && is_ns(&point.mono_ns)
}

fn is_process_id(process_id: &str) -> bool {
    uuid::Uuid::parse_str(process_id).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROCESS: &str = "8b888888-8888-4888-8888-888888888888";

    fn reference(id: &str) -> Reference {
        Reference {
            process_id: PROCESS.into(),
            id: id.into(),
        }
    }

    fn point() -> Point {
        Point {
            process_id: PROCESS.into(),
            unix_ns: "1800000000061000000".into(),
            mono_ns: "200061000000".into(),
        }
    }

    #[test]
    fn values_round_trip_in_the_schema_shapes() {
        let duty = DutyRevision {
            duty: reference("7"),
            revision: 2,
        };
        let header = duty.to_header();
        assert_eq!(
            header,
            format!(r#"{{"duty":{{"process_id":"{PROCESS}","id":"7"}},"revision":2}}"#)
        );
        assert_eq!(DutyRevision::parse(&header), Some(duty));

        let attempt = reference("41");
        assert_eq!(parse_attempt(&attempt_header(&attempt)), Some(attempt));

        let evidence = PublicationEvidence {
            publication: reference("83"),
            invoked: Some(point()),
            outcome: PublicationOutcome::Accepted,
        };
        let header = evidence.to_header();
        assert!(header.contains(r#""outcome":"accepted""#), "{header}");
        assert_eq!(PublicationEvidence::parse(&header), Some(evidence));
        let local = PublicationEvidence {
            publication: reference("84"),
            invoked: None,
            outcome: PublicationOutcome::Failed,
        };
        assert_eq!(PublicationEvidence::parse(&local.to_header()), Some(local));
    }

    #[test]
    fn malformed_values_are_ignored() {
        for value in [
            "",
            "{}",
            "not json",
            r#"{"duty":{"process_id":"p","id":"7"},"revision":0}"#,
            r#"{"duty":{"process_id":"8b888888-8888-4888-8888-888888888888","id":""},"revision":0}"#,
            r#"{"duty":{"process_id":"8b888888-8888-4888-8888-888888888888","id":"7"},"revision":-1}"#,
            r#"{"duty":{"process_id":"8b888888-8888-4888-8888-888888888888","id":"7"},"revision":0,"x":1}"#,
        ] {
            assert_eq!(DutyRevision::parse(value), None, "{value}");
        }
        assert_eq!(parse_attempt(r#"{"process_id":"p","id":"1"}"#), None);
        assert_eq!(
            parse_attempt(&attempt_header(&reference(&"x".repeat(257)))),
            None
        );

        let evidence = |invoked: Option<Point>, outcome| {
            PublicationEvidence {
                publication: reference("83"),
                invoked,
                outcome,
            }
            .to_header()
        };
        let foreign = Point {
            process_id: "7c777777-7777-4777-8777-777777777777".into(),
            ..point()
        };
        let leading_zero = Point {
            mono_ns: "0200".into(),
            ..point()
        };
        for value in [
            evidence(None, PublicationOutcome::Accepted),
            evidence(Some(foreign), PublicationOutcome::Accepted),
            evidence(Some(leading_zero), PublicationOutcome::Accepted),
            evidence(Some(point()), PublicationOutcome::Accepted).replace("accepted", "sent"),
        ] {
            assert_eq!(PublicationEvidence::parse(&value), None, "{value}");
        }
    }
}
