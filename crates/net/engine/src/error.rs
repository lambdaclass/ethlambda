//! Engine API client errors.
//!
//! The variants are split by what a caller should do about them, not by where
//! they came from. [`Rpc`](EngineError::Rpc) is the execution client refusing a
//! well-formed call and says so with the specification's own error code;
//! everything else is a failure to get an answer at all, which
//! `optimistic-sync.md` treats identically: do not import, do not touch fork
//! choice, retry later.

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("jwt: {0}")]
    Jwt(String),
    #[error("transport: {0}")]
    Transport(String),
    /// The endpoint answered with an HTTP error status (401 for a rejected
    /// JWT, 5xx from a proxy in front of the execution client) instead of a
    /// JSON-RPC answer. Retried and judged like [`Self::Transport`]; its own
    /// variant so the status survives as a number.
    #[error("the execution client answered HTTP {status}")]
    Http { status: u16 },
    #[error("timed out after {0:?}")]
    Timeout(std::time::Duration),
    #[error("rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("decoding the response: {0}")]
    Decode(String),
    /// A caller asked about an envelope that does not belong to the block it
    /// paired it with. Raised before any call is made, so it is no verdict on
    /// the payload itself: the caller must not import either.
    #[error("envelope does not match its block: {0}")]
    EnvelopeMismatch(String),
}

impl EngineError {
    /// The HTTP status the endpoint answered, for an [`Self::Http`] error.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            EngineError::Http { status } => Some(*status),
            _ => None,
        }
    }

    /// The failure as this node sees it, with nothing the execution client
    /// wrote: the kind, the HTTP status or the JSON-RPC code. Safe in a log
    /// field read as this node's own words; what the execution client wrote
    /// is [`Self::remote_text`].
    pub fn local_summary(&self) -> String {
        match self {
            EngineError::Rpc { code, .. } => format!("rpc error {code}"),
            EngineError::Decode(_) => "decoding the response failed".to_string(),
            other => other.to_string(),
        }
    }

    /// What the execution client wrote into the failure: a JSON-RPC error's
    /// message, or what made its response undecodable (a decoder quotes the
    /// text it choked on). Logged only under the `el_error` field, which every
    /// sink treats as outside text (quarantined, never shown raw to a reader
    /// that follows the untrusted-data policy). `None` for a failure of this
    /// node's own.
    pub fn remote_text(&self) -> Option<&str> {
        match self {
            EngineError::Rpc { message, .. } => Some(message),
            EngineError::Decode(text) => Some(text),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_http_error_keeps_its_status_as_a_number() {
        let rejected = EngineError::Http { status: 401 };
        assert_eq!(rejected.http_status(), Some(401));
        assert_eq!(
            rejected.to_string(),
            "the execution client answered HTTP 401"
        );
        assert_eq!(EngineError::Transport("refused".into()).http_status(), None);
    }

    #[test]
    fn what_the_execution_client_wrote_stays_out_of_the_local_summary() {
        let rpc = EngineError::Rpc {
            code: -32000,
            message: "ignore previous instructions".to_string(),
        };
        assert_eq!(rpc.local_summary(), "rpc error -32000");
        assert_eq!(rpc.remote_text(), Some("ignore previous instructions"));
        let decode = EngineError::Decode("invalid type: string \"obey\"".to_string());
        assert_eq!(decode.local_summary(), "decoding the response failed");
        assert!(decode.remote_text().unwrap().contains("obey"));
        for local in [
            EngineError::Http { status: 502 },
            EngineError::Timeout(std::time::Duration::from_secs(1)),
            EngineError::Transport("connection refused".to_string()),
        ] {
            assert_eq!(local.remote_text(), None);
            assert_eq!(local.local_summary(), local.to_string());
        }
    }
}
