//! Signing through a Web3Signer remote signer.
//!
//! The key never enters this process: each signature is a `POST
//! /api/v1/eth2/sign/{pubkey}` carrying the message, the fork it is signed
//! under and the signing root, and the signer answers with the signature. The
//! message travels in full rather than as its root alone because the signer
//! keeps a slashing-protection record of its own, beside this client's (see
//! [`crate::slashing_protection`]), and it can only refuse a double vote it
//! can read. The root is sent as well so the signer can check the two agree.
//!
//! Request shapes follow Web3Signer's own OpenAPI
//! (`core/src/main/resources/openapi-specs/eth2/signing/schemas.yaml`):
//! quoted integers, `0x`-prefixed hex, and a fork-named `version` on the
//! containers that changed shape across forks.

use std::time::Duration;

use ethlambda_logging::sanitize::redact_endpoint_url;
use ethlambda_types::beacon::builder::{BuilderRequestAuth, ValidatorRegistrationV1};
use ethlambda_types::beacon::containers::altair::{
    ContributionAndProof, SyncAggregatorSelectionData,
};
use ethlambda_types::beacon::containers::gloas::{
    ExecutionPayloadEnvelope, PayloadAttestationData, ProposerPreferences,
};
use ethlambda_types::beacon::containers::shared::{
    AttestationData, BeaconBlockHeader, Fork, VoluntaryExit,
};
use ethlambda_types::beacon::containers::{electra, gloas};
use ethlambda_types::beacon::primitives::{BLS_SIGNATURE_SIZE, BlsPubkey, BlsSignature, Root};
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::beacon_node::dto::{encode_hex, parse_signature};
use crate::error::{Error, Result};

/// How long one signing request may take. The same bound the beacon node
/// client uses; every duty is cut off by its own slot deadline anyway, and a
/// signer slower than this is one whose signatures arrive too late to count.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);

/// Web3Signer's answer when its slashing protection refused the message.
const SLASHING_PROTECTION_REFUSED: u16 = 412;

/// The most of a failed answer's body read: enough to say why. A longer body
/// is cut, never held whole, so a hostile or broken signer cannot make the
/// client allocate what it sends.
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;

/// The longest successful answer's body accepted. A signature's answer is a
/// few hundred bytes, but a signer may pretty-print it or add fields of its
/// own, so the bound is generous. One byte past it is read to tell a body of
/// exactly this size, which is accepted, from a longer one, which is refused
/// without reading the rest.
const MAX_SUCCESS_BODY_BYTES: usize = 64 * 1024;

/// The most requests one signer is sent at once; the rest of a batch waits
/// its turn.
///
/// The client speaks HTTP/1.1, so every request in flight is a connection of
/// its own. A duty asks for all its signatures together, and uncapped that is
/// a socket per key: a thousand remote keys at an epoch boundary would open a
/// thousand, past the usual 1024 descriptor limit, at which point `connect`
/// fails and every remote signature with it. Capped, a signer costs this many
/// descriptors however many keys it holds, and its connections are reused
/// from one capful to the next. A healthy signer answers in milliseconds, so
/// a thousand signatures still fit many times over in the signing budget.
pub const MAX_CONCURRENT_REQUESTS: usize = 64;

/// One remote signer, shared by every validator whose key it holds.
pub struct Web3Signer {
    base_url: String,
    client: reqwest::Client,
    /// One permit per request in flight; see [`MAX_CONCURRENT_REQUESTS`].
    /// Per signer, so one that is slow holds up only its own keys.
    in_flight: Semaphore,
}

impl Web3Signer {
    /// Build a client for the signer at `url`, which is the server's base
    /// (`https://signer:9000`), not the signing path.
    ///
    /// Building one sets up a TLS configuration and a connection pool, so it
    /// is not free: callers that hold a lock build it before taking the lock
    /// (see [`crate::keys::ValidatorStore::insert_remote_signer`]).
    pub fn new(url: &str) -> Result<Self> {
        Self::with_cap(url, MAX_CONCURRENT_REQUESTS)
    }

    /// [`Self::new`], sent at most `cap` requests at once.
    pub(crate) fn with_cap(url: &str, cap: usize) -> Result<Self> {
        let base_url = Self::normalize_url(url)?;
        let client = reqwest::Client::builder()
            // rustls, not whatever backend reqwest's unified features pick (#944).
            .use_rustls_tls()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|err| Error::Keystore {
                // Already through `normalize_url`, so nothing left to redact.
                path: base_url.clone(),
                reason: format!("could not build an HTTP client: {err}"),
            })?;
        Ok(Self {
            base_url,
            client,
            in_flight: Semaphore::new(cap),
        })
    }

    /// The base URL the signer at `url` is reached at and known by, or why
    /// `url` cannot name a signer.
    ///
    /// It is the URL as the parser read it, with any trailing slash trimmed,
    /// not the text given. Every request is built from it and the store keys
    /// its clients by it, and the parser forgives what a string does not: it
    /// strips surrounding whitespace and lowercases the host. Built from the
    /// text, `https://signer:9000 ` would pass every check below and then
    /// fail at each signature, on a request URL with a space in the middle
    /// of it, and `https://Signer:9000` would be a second signer beside
    /// `https://signer:9000`, with a client and a cap on requests in flight
    /// of its own.
    ///
    /// Anything that looks a client up by URL normalizes first.
    pub fn normalize_url(url: &str) -> Result<String> {
        // Every error below names the URL as `redact` renders it, never as
        // given: these errors are logged, at startup and on import, and a URL
        // refused for its shape may still carry a `user:password@` that the
        // credentials check further down never got to reject.
        let invalid = |reason: &str| Error::Keystore {
            path: redact(url),
            reason: reason.to_string(),
        };
        let parsed = reqwest::Url::parse(url)
            .map_err(|err| invalid(&format!("not a valid remote signer URL: {err}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(invalid("a remote signer URL must be http or https"));
        }
        // The URL is named in every error this client raises about the
        // signer, and those are logged. Credentials embedded in it would be
        // logged with them, so they are refused rather than redacted: the
        // signer's own authentication is TLS, not basic auth.
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(invalid("a remote signer URL must not carry credentials"));
        }
        // The signing path is appended to the base, so a query or fragment
        // would swallow it (`https://signer?token=abc` would request `/`), and
        // a token in the query would be logged with every signing error.
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(invalid(
                "a remote signer URL must not carry a query string or fragment",
            ));
        }
        Ok(parsed.as_str().trim_end_matches('/').to_string())
    }

    /// The signer's base URL, as [`Self::normalize_url`] renders it.
    pub fn url(&self) -> &str {
        &self.base_url
    }

    /// Ask the signer for `pubkey`'s signature over `request`.
    ///
    /// Every failure is an [`Error::Signing`]: a refusal by the signer's
    /// slashing protection, a key the signer does not hold, and a transport
    /// failure all cost this one signature and nothing else, and none of them
    /// is something retrying within the slot would change.
    pub async fn sign(
        &self,
        pubkey: &BlsPubkey,
        request: &SigningRequest<'_>,
    ) -> Result<BlsSignature> {
        let pubkey_hex = encode_hex(&pubkey.0);
        let url = format!("{}/api/v1/eth2/sign/{pubkey_hex}", self.base_url);
        let failed = |reason: String, remote: Option<String>| Error::Signing {
            pubkey: *pubkey,
            reason,
            remote,
        };
        // The signer as these errors name it: they are logged, and the base
        // URL may still hold a token in its path (`normalize_url` refuses
        // only credentials, queries and fragments). reqwest's own errors name
        // the whole request URL, so they are written without it.
        let signer = || redact_endpoint_url(&self.base_url);

        // Held until the answer is read. Waiting for one is part of what the
        // caller's deadline bounds, and a request dropped at that deadline
        // gives its permit back at once.
        let _permit = self.in_flight.acquire().await.map_err(|_| {
            failed(
                format!("remote signer {} is no longer in use", signer()),
                None,
            )
        })?;
        // The round trip alone, from here to the answer or the failure: the
        // wait for a permit above is this client's own queue, not the signer.
        let _timing = crate::metrics::time_remote_signer_request();
        let started = std::time::Instant::now();

        let response = self
            .client
            .post(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(request)
            .send()
            .await
            .map_err(|err| {
                failed(
                    format!("remote signer {}: {}", signer(), err.without_url()),
                    None,
                )
            })?;

        // The status decides first, before anything the signer wrote is read:
        // the refusal and a missing key are told by it alone, so no body can
        // make another failure look like one, and a failure's body and a
        // success's are read under bounds of their own.
        let status = response.status();
        if status.as_u16() == SLASHING_PROTECTION_REFUSED {
            return Err(Error::RemoteSlashingRefusal {
                pubkey: *pubkey,
                signer: signer(),
            });
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(failed(
                format!("remote signer {} does not hold this key", signer()),
                None,
            ));
        }
        // A failure's body is cut at its bound, and the read stops there. A
        // success's is read one byte past its bound: a body that ends at the
        // bound is whole and accepted, and only one that goes past it fills
        // the read and is refused.
        let limit = if status.is_success() {
            MAX_SUCCESS_BODY_BYTES + 1
        } else {
            MAX_ERROR_BODY_BYTES
        };
        let (body, filled) = read_bounded_body(response, limit).await.map_err(|err| {
            failed(
                format!("remote signer {}: {}", signer(), err.without_url()),
                None,
            )
        })?;
        let body = String::from_utf8_lossy(&body);

        if !status.is_success() {
            // Credentials masked in the whole body before it is cut, so the
            // cut can never strand part of one unmasked.
            let body = ethlambda_logging::taint::redact_credentials(body.trim());
            return Err(failed(
                format!("remote signer {} answered {status}", signer()),
                Some(truncate(&body)),
            ));
        }
        if filled {
            return Err(failed(
                format!(
                    "remote signer {}: the answer is longer than {MAX_SUCCESS_BODY_BYTES} bytes",
                    signer()
                ),
                None,
            ));
        }

        let signature = parse_signature_body(&body).map_err(|err| {
            failed(
                format!(
                    "remote signer {}: the answer holds no readable signature",
                    signer()
                ),
                Some(truncate(&err.to_string())),
            )
        })?;
        // A signature's round trip feeds the remote signer's drift detector
        // (`A-PERF-001`, scope `remote_signer`); failures are logged apart.
        ethlambda_logging::observe::latency(
            ethlambda_logging::LatencyScope::RemoteSigner,
            started.elapsed().as_secs_f64() * 1_000.0,
        );
        Ok(signature)
    }
}

/// `response`'s body, read chunk by chunk up to `limit` bytes: only what fits
/// is copied out of each chunk, and the read stops as soon as `limit` bytes
/// are held, without waiting for another chunk or the end of the body (a
/// signer that stalls after exactly `limit` bytes would otherwise hold the
/// answer until the request's timeout). Returns the bytes and whether they
/// filled `limit`, in which case the body may go on past it.
async fn read_bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> std::result::Result<(Vec<u8>, bool), reqwest::Error> {
    let mut bytes = Vec::new();
    if limit == 0 {
        return Ok((bytes, true));
    }
    while let Some(chunk) = response.chunk().await? {
        let room = limit - bytes.len();
        let take = chunk.len().min(room);
        bytes.extend_from_slice(&chunk[..take]);
        if bytes.len() >= limit {
            return Ok((bytes, true));
        }
    }
    Ok((bytes, false))
}

/// The most of a failed response's body that goes into an error, and so into
/// a log line: enough to say why, not a whole error page.
const MAX_LOGGED_BODY: usize = 200;

fn truncate(body: &str) -> String {
    match body.char_indices().nth(MAX_LOGGED_BODY) {
        Some((cut, _)) => format!("{}...", &body[..cut]),
        None => body.to_string(),
    }
}

/// `url` with anything that could be a credential cut out, for an error
/// message: everything before the last `@`, and any query string or
/// fragment. Works on text rather than a parsed URL, since it is what
/// reports a URL that does not parse.
///
/// The `@` is looked for first, in the whole of what follows the scheme and
/// not in the authority alone. A password may hold a `/`, a `?` or a `#`,
/// and those are exactly the URLs that end up here, since each fails to
/// parse: cutting the path, query or fragment off first would cut the
/// password in two and print its front half (`https://admin:p#ss@signer`),
/// or take the userinfo for a path and print all of it
/// (`https://admin:tok/en@signer`). A path that holds an `@` of its own
/// loses everything before it; an error naming too little of a URL is the
/// side to err on.
fn redact(url: &str) -> String {
    // Only what can be a scheme is kept as one. Text before a `://` that
    // holds anything else is a URL written without its scheme, with the
    // `://` somewhere in its userinfo.
    let is_scheme = |text: &str| {
        text.starts_with(|first: char| first.is_ascii_alphabetic())
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => (Some(scheme), rest),
        _ => (None, url),
    };
    let rest = match rest.rsplit_once('@') {
        Some((_, host)) => host,
        None => rest,
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    match scheme {
        Some(scheme) => format!("{scheme}://{rest}"),
        None => rest.to_string(),
    }
}

/// The signature out of a `200` body: `{"signature": "0x..."}` when the
/// signer honoured `Accept: application/json`, or the bare hex string an
/// older signer answers with regardless.
fn parse_signature_body(body: &str) -> Result<BlsSignature> {
    #[derive(serde::Deserialize)]
    struct SignatureResponse {
        signature: String,
    }
    let hex = match serde_json::from_str::<SignatureResponse>(body) {
        Ok(response) => response.signature,
        Err(_) => body.trim().trim_matches('"').to_string(),
    };
    let signature = parse_signature(&hex).map_err(|err| {
        Error::Decode(format!(
            "the signature in the response is unreadable: {err}"
        ))
    })?;
    debug_assert_eq!(signature.0.len(), BLS_SIGNATURE_SIZE);
    Ok(signature)
}

/// The fork a message is signed under, as the signer wants it told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForkInfo {
    pub fork: Fork,
    pub genesis_validators_root: Root,
}

/// One signing request: what kind of message, under which fork, over which
/// root, and the message itself.
#[derive(Serialize)]
pub struct SigningRequest<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Absent for a builder registration only: its domain is the genesis fork
    /// version under a zero validators root, which the signer takes from its
    /// own network configuration, and Web3Signer's schema has no `fork_info`
    /// for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork_info: Option<ForkInfo>,
    #[serde(rename = "signingRoot")]
    pub signing_root: Root,
    #[serde(flatten)]
    pub body: SigningBody<'a>,
}

impl<'a> SigningRequest<'a> {
    pub fn new(
        fork_info: impl Into<Option<ForkInfo>>,
        signing_root: Root,
        body: SigningBody<'a>,
    ) -> Self {
        Self {
            kind: body.kind(),
            fork_info: fork_info.into(),
            signing_root,
            body,
        }
    }
}

/// The message half of a request, one field per Web3Signer request type.
///
/// Untagged on purpose: the `type` discriminator is a sibling of these fields
/// in the request, not a tag around them, so the variant contributes its one
/// field and [`SigningRequest`] writes the `type` beside it.
#[derive(Serialize)]
#[serde(untagged)]
pub enum SigningBody<'a> {
    Attestation {
        attestation: &'a AttestationData,
    },
    RandaoReveal {
        randao_reveal: RandaoReveal,
    },
    Block {
        beacon_block: VersionedHeader,
    },
    AggregationSlot {
        aggregation_slot: AggregationSlot,
    },
    AggregateAndProof {
        aggregate_and_proof: Versioned<AggregateAndProofRef<'a>>,
    },
    SyncCommitteeMessage {
        sync_committee_message: SyncCommitteeMessage,
    },
    SyncCommitteeSelectionProof {
        sync_aggregator_selection_data: SyncAggregatorSelectionData,
    },
    SyncCommitteeContributionAndProof {
        contribution_and_proof: &'a ContributionAndProof,
    },
    ExecutionPayloadEnvelope {
        execution_payload_envelope: Versioned<&'a ExecutionPayloadEnvelope>,
    },
    PayloadAttestationMessage {
        payload_attestation_message: Versioned<&'a PayloadAttestationData>,
    },
    VoluntaryExit {
        voluntary_exit: &'a VoluntaryExit,
    },
    ValidatorRegistration {
        validator_registration: &'a ValidatorRegistrationV1,
    },
    ProposerPreferences {
        proposer_preferences: Versioned<&'a ProposerPreferences>,
    },
    /// A gloas builder request authorization, as Web3Signer's
    /// `BUILDER_REQUEST_AUTH` takes it (Lighthouse and Prysm send the same
    /// shape): the message under `data`, versioned by fork name, and no
    /// `fork_info`, since its domain is the genesis fork version's.
    BuilderRequestAuth {
        builder_request_auth: Versioned<&'a BuilderRequestAuth>,
    },
}

impl SigningBody<'_> {
    /// Web3Signer's `type` for this message.
    fn kind(&self) -> &'static str {
        match self {
            Self::Attestation { .. } => "ATTESTATION",
            Self::RandaoReveal { .. } => "RANDAO_REVEAL",
            Self::Block { .. } => "BLOCK_V2",
            Self::AggregationSlot { .. } => "AGGREGATION_SLOT",
            Self::AggregateAndProof { .. } => "AGGREGATE_AND_PROOF_V2",
            Self::SyncCommitteeMessage { .. } => "SYNC_COMMITTEE_MESSAGE",
            Self::SyncCommitteeSelectionProof { .. } => "SYNC_COMMITTEE_SELECTION_PROOF",
            Self::SyncCommitteeContributionAndProof { .. } => {
                "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF"
            }
            Self::ExecutionPayloadEnvelope { .. } => "EXECUTION_PAYLOAD_ENVELOPE",
            Self::PayloadAttestationMessage { .. } => "PAYLOAD_ATTESTATION_MESSAGE",
            Self::VoluntaryExit { .. } => "VOLUNTARY_EXIT",
            Self::ValidatorRegistration { .. } => "VALIDATOR_REGISTRATION",
            Self::ProposerPreferences { .. } => "PROPOSER_PREFERENCES",
            Self::BuilderRequestAuth { .. } => "BUILDER_REQUEST_AUTH",
        }
    }
}

#[derive(Serialize)]
pub struct RandaoReveal {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    pub epoch: u64,
}

#[derive(Serialize)]
pub struct AggregationSlot {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    pub slot: u64,
}

#[derive(Serialize)]
pub struct SyncCommitteeMessage {
    pub beacon_block_root: Root,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    pub slot: u64,
}

/// A block, as the signer wants it: the fork's name and the header alone.
/// The body never travels; its root in the header is what the signature
/// covers.
#[derive(Serialize)]
pub struct VersionedHeader {
    pub version: String,
    pub block_header: BeaconBlockHeader,
}

/// A container whose JSON shape the signer selects by fork name.
#[derive(Serialize)]
pub struct Versioned<T> {
    pub version: String,
    pub data: T,
}

/// An `AggregateAndProof` of either fork this client publishes, by reference.
#[derive(Clone, Copy, Serialize)]
#[serde(untagged)]
pub enum AggregateAndProofRef<'a> {
    Electra(&'a electra::AggregateAndProof),
    Gloas(&'a gloas::AggregateAndProof),
}

impl AggregateAndProofRef<'_> {
    /// The slot of the votes being republished, which is the slot the
    /// wrapper's signature is domained on.
    pub fn slot(&self) -> u64 {
        match self {
            Self::Electra(message) => message.aggregate.data.slot,
            Self::Gloas(message) => message.aggregate.data.slot,
        }
    }

    pub fn hash_tree_root(&self) -> Root {
        use ethlambda_types::beacon::primitives::HashTreeRoot as _;
        match self {
            Self::Electra(message) => message.hash_tree_root(),
            Self::Gloas(message) => message.hash_tree_root(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::shared::Checkpoint;
    use serde_json::json;

    fn fork_info() -> ForkInfo {
        ForkInfo {
            fork: Fork {
                previous_version: [0, 0, 0, 0],
                current_version: [1, 0, 0, 0],
                epoch: 74_240,
            },
            genesis_validators_root: Root::repeat_byte(0xaa),
        }
    }

    fn attestation_data() -> AttestationData {
        AttestationData {
            slot: 3200,
            index: 2,
            beacon_block_root: Root::repeat_byte(1),
            source: Checkpoint {
                epoch: 99,
                root: Root::repeat_byte(2),
            },
            target: Checkpoint {
                epoch: 100,
                root: Root::repeat_byte(3),
            },
        }
    }

    fn encode(request: &SigningRequest<'_>) -> serde_json::Value {
        serde_json::to_value(request).expect("serializes")
    }

    /// The exact wire shape, pinned against Web3Signer's `AttestationSigning`
    /// schema: `type` beside `fork_info`, `signingRoot` camel-cased, every
    /// integer quoted, every hash `0x`-prefixed.
    #[test]
    fn an_attestation_request_has_web3signers_shape() {
        let data = attestation_data();
        let request = SigningRequest::new(
            fork_info(),
            Root::repeat_byte(9),
            SigningBody::Attestation { attestation: &data },
        );
        assert_eq!(
            encode(&request),
            json!({
                "type": "ATTESTATION",
                "fork_info": {
                    "fork": {
                        "previous_version": "0x00000000",
                        "current_version": "0x01000000",
                        "epoch": "74240"
                    },
                    "genesis_validators_root": format!("0x{}", "aa".repeat(32))
                },
                "signingRoot": format!("0x{}", "09".repeat(32)),
                "attestation": {
                    "slot": "3200",
                    "index": "2",
                    "beacon_block_root": format!("0x{}", "01".repeat(32)),
                    "source": { "epoch": "99", "root": format!("0x{}", "02".repeat(32)) },
                    "target": { "epoch": "100", "root": format!("0x{}", "03".repeat(32)) }
                }
            })
        );
    }

    #[test]
    fn every_body_names_its_type_and_its_one_field() {
        let data = attestation_data();
        let header = BeaconBlockHeader {
            slot: 3200,
            proposer_index: 7,
            parent_root: Root::repeat_byte(1),
            state_root: Root::repeat_byte(2),
            body_root: Root::repeat_byte(3),
        };
        let exit = VoluntaryExit {
            epoch: 100,
            validator_index: 7,
        };
        let cases: Vec<(SigningBody<'_>, &str, &str)> = vec![
            (
                SigningBody::Attestation { attestation: &data },
                "ATTESTATION",
                "attestation",
            ),
            (
                SigningBody::VoluntaryExit {
                    voluntary_exit: &exit,
                },
                "VOLUNTARY_EXIT",
                "voluntary_exit",
            ),
            (
                SigningBody::RandaoReveal {
                    randao_reveal: RandaoReveal { epoch: 100 },
                },
                "RANDAO_REVEAL",
                "randao_reveal",
            ),
            (
                SigningBody::Block {
                    beacon_block: VersionedHeader {
                        version: "ELECTRA".to_string(),
                        block_header: header,
                    },
                },
                "BLOCK_V2",
                "beacon_block",
            ),
            (
                SigningBody::AggregationSlot {
                    aggregation_slot: AggregationSlot { slot: 3200 },
                },
                "AGGREGATION_SLOT",
                "aggregation_slot",
            ),
            (
                SigningBody::SyncCommitteeMessage {
                    sync_committee_message: SyncCommitteeMessage {
                        beacon_block_root: Root::ZERO,
                        slot: 3200,
                    },
                },
                "SYNC_COMMITTEE_MESSAGE",
                "sync_committee_message",
            ),
            (
                SigningBody::SyncCommitteeSelectionProof {
                    sync_aggregator_selection_data: SyncAggregatorSelectionData {
                        slot: 3200,
                        subcommittee_index: 1,
                    },
                },
                "SYNC_COMMITTEE_SELECTION_PROOF",
                "sync_aggregator_selection_data",
            ),
        ];
        for (body, kind, field) in cases {
            let encoded = encode(&SigningRequest::new(fork_info(), Root::ZERO, body));
            assert_eq!(encoded["type"], kind);
            assert!(
                encoded.get(field).is_some(),
                "{kind} must carry its message under `{field}`: {encoded}"
            );
            assert_eq!(
                encoded.as_object().expect("object").len(),
                4,
                "{kind}: type, fork_info, signingRoot and the message, nothing else"
            );
        }
    }

    /// Web3Signer's `VoluntaryExit` schema: both fields quoted integers.
    #[test]
    fn a_voluntary_exit_request_has_web3signers_shape() {
        let exit = VoluntaryExit {
            epoch: 269_568,
            validator_index: 1234,
        };
        let encoded = encode(&SigningRequest::new(
            fork_info(),
            Root::repeat_byte(0x11),
            SigningBody::VoluntaryExit {
                voluntary_exit: &exit,
            },
        ));
        assert_eq!(encoded["type"], "VOLUNTARY_EXIT");
        assert_eq!(
            encoded["voluntary_exit"],
            serde_json::json!({ "epoch": "269568", "validator_index": "1234" })
        );
        assert_eq!(
            encoded["signingRoot"],
            format!("0x{}", "11".repeat(32)),
            "the root travels, so the signer can refuse one it does not derive itself"
        );
    }

    #[test]
    fn a_block_request_carries_the_fork_name_and_the_header_only() {
        let header = BeaconBlockHeader {
            slot: 3200,
            proposer_index: 7,
            parent_root: Root::repeat_byte(1),
            state_root: Root::repeat_byte(2),
            body_root: Root::repeat_byte(3),
        };
        let request = SigningRequest::new(
            fork_info(),
            Root::ZERO,
            SigningBody::Block {
                beacon_block: VersionedHeader {
                    version: "FULU".to_string(),
                    block_header: header,
                },
            },
        );
        assert_eq!(
            encode(&request)["beacon_block"],
            json!({
                "version": "FULU",
                "block_header": {
                    "slot": "3200",
                    "proposer_index": "7",
                    "parent_root": format!("0x{}", "01".repeat(32)),
                    "state_root": format!("0x{}", "02".repeat(32)),
                    "body_root": format!("0x{}", "03".repeat(32))
                }
            })
        );
    }

    #[test]
    fn a_payload_attestation_request_is_versioned_gloas() {
        let data = PayloadAttestationData {
            beacon_block_root: Root::repeat_byte(5),
            slot: 3200,
            payload_present: true,
            blob_data_available: false,
        };
        let request = SigningRequest::new(
            fork_info(),
            Root::ZERO,
            SigningBody::PayloadAttestationMessage {
                payload_attestation_message: Versioned {
                    version: "GLOAS".to_string(),
                    data: &data,
                },
            },
        );
        assert_eq!(
            encode(&request)["payload_attestation_message"],
            json!({
                "version": "GLOAS",
                "data": {
                    "beacon_block_root": format!("0x{}", "05".repeat(32)),
                    "slot": "3200",
                    "payload_present": true,
                    "blob_data_available": false
                }
            })
        );
    }

    /// Web3Signer's `ValidatorRegistrationSigning`: the registration under
    /// `validator_registration`, and no `fork_info`, since the signer takes
    /// the builder domain's genesis fork version from its own configuration.
    #[test]
    fn a_registration_request_has_web3signers_shape_and_no_fork_info() {
        let registration = ValidatorRegistrationV1 {
            fee_recipient: ethlambda_types::beacon::primitives::H160([0xab; 20]),
            gas_limit: 36_000_000,
            timestamp: 1_700_000_000,
            pubkey: BlsPubkey([0x11; 48]),
        };
        let encoded = encode(&SigningRequest::new(
            None,
            Root::repeat_byte(0x22),
            SigningBody::ValidatorRegistration {
                validator_registration: &registration,
            },
        ));
        assert_eq!(
            encoded,
            json!({
                "type": "VALIDATOR_REGISTRATION",
                "signingRoot": format!("0x{}", "22".repeat(32)),
                "validator_registration": {
                    "fee_recipient": format!("0x{}", "ab".repeat(20)),
                    "gas_limit": "36000000",
                    "timestamp": "1700000000",
                    "pubkey": format!("0x{}", "11".repeat(48))
                }
            })
        );
    }

    /// Web3Signer's `BUILDER_REQUEST_AUTH`: the authorization under
    /// `builder_request_auth`, versioned `GLOAS`, its `data` as hex and its
    /// slot quoted, with no `fork_info`.
    #[test]
    fn a_builder_request_auth_request_has_the_signers_shape_and_no_fork_info() {
        let auth = BuilderRequestAuth {
            data: b"builder.example.com".to_vec().try_into().unwrap(),
            slot: 3200,
        };
        let encoded = encode(&SigningRequest::new(
            None,
            Root::repeat_byte(0x44),
            SigningBody::BuilderRequestAuth {
                builder_request_auth: Versioned {
                    version: "GLOAS".to_string(),
                    data: &auth,
                },
            },
        ));
        assert_eq!(
            encoded,
            json!({
                "type": "BUILDER_REQUEST_AUTH",
                "signingRoot": format!("0x{}", "44".repeat(32)),
                "builder_request_auth": {
                    "version": "GLOAS",
                    "data": {
                        "data": format!("0x{}", hex::encode(b"builder.example.com")),
                        "slot": "3200"
                    }
                }
            })
        );
    }

    /// Web3Signer's `PROPOSER_PREFERENCES`: a gloas-versioned request, whose
    /// root the signer derives at the fork it is told.
    #[test]
    fn a_proposer_preferences_request_is_versioned_gloas() {
        let preferences = ProposerPreferences {
            dependent_root: Root::repeat_byte(0x33),
            proposal_slot: 3200,
            validator_index: 7,
            fee_recipient: ethlambda_types::beacon::primitives::H160([0xab; 20]),
            target_gas_limit: 60_000_000,
        };
        let encoded = encode(&SigningRequest::new(
            fork_info(),
            Root::ZERO,
            SigningBody::ProposerPreferences {
                proposer_preferences: Versioned {
                    version: "GLOAS".to_string(),
                    data: &preferences,
                },
            },
        ));
        assert_eq!(encoded["type"], "PROPOSER_PREFERENCES");
        assert!(encoded.get("fork_info").is_some());
        assert_eq!(
            encoded["proposer_preferences"],
            json!({
                "version": "GLOAS",
                "data": {
                    "dependent_root": format!("0x{}", "33".repeat(32)),
                    "proposal_slot": "3200",
                    "validator_index": "7",
                    "fee_recipient": format!("0x{}", "ab".repeat(20)),
                    "target_gas_limit": "60000000"
                }
            })
        );
    }

    #[test]
    fn a_failed_response_body_is_cut_short_before_it_is_reported() {
        let long = "x".repeat(1_000);
        assert_eq!(truncate(&long).len(), MAX_LOGGED_BODY + 3);
        assert_eq!(truncate("short"), "short");
    }

    #[test]
    fn the_signature_is_read_from_json_or_from_a_bare_string() {
        let hex = format!("0x{}", "ab".repeat(BLS_SIGNATURE_SIZE));
        let from_json =
            parse_signature_body(&format!("{{\"signature\":\"{hex}\"}}")).expect("json");
        let from_text = parse_signature_body(&format!("{hex}\n")).expect("text");
        assert_eq!(from_json, from_text);
        assert_eq!(from_json.0, [0xab; BLS_SIGNATURE_SIZE]);
        assert!(parse_signature_body("0x1234").is_err());
    }

    #[test]
    fn the_url_must_be_http_or_https() {
        assert!(Web3Signer::new("https://signer:9000/").is_ok());
        assert_eq!(
            Web3Signer::new("https://signer:9000/")
                .expect("valid")
                .url(),
            "https://signer:9000"
        );
        assert!(Web3Signer::new("ftp://signer:9000").is_err());
        let Err(err) = Web3Signer::new("https://user:secret@signer:9000") else {
            panic!("a URL carrying credentials must be refused");
        };
        assert!(!err.to_string().contains("secret"), "{err}");
        assert!(Web3Signer::new("signer:9000").is_err());
        assert!(Web3Signer::new("not a url").is_err());
    }

    /// A URL refused for its shape must not put its credentials into the
    /// error either: the scheme and parse checks run before the credentials
    /// one, and every one of these errors is logged.
    #[test]
    fn no_refusal_echoes_the_urls_credentials() {
        for url in [
            "ftp://admin:s3cret@signer:9000",
            "https://admin:s3cret@signer:notaport",
            "https://admin:s3cret@signer:9000",
            "https://signer:9000?token=s3cret",
            "https://signer:9000/#s3cret",
        ] {
            let Err(err) = Web3Signer::new(url) else {
                panic!("{url} must be refused");
            };
            assert!(!err.to_string().contains("s3cret"), "{url}: {err}");
        }
    }

    /// A password holding a `#`, a `/` or a `?` makes the URL unparseable,
    /// so it is reported, and the character must not be where the report
    /// stops looking for the userinfo: no part of the password, before or
    /// after it, may be printed.
    #[test]
    fn a_password_holding_a_delimiter_is_not_echoed_either() {
        for url in [
            "https://admin:s3c#ret@signer:9000",
            "https://admin:s3c/ret@signer:9000",
            "https://admin:s3c?ret@signer:9000",
            "https://admin:s3c@ret@signer:9000",
            // No scheme, and a `://` inside the password.
            "admin:s3c://ret@signer:9000",
        ] {
            let Err(err) = Web3Signer::new(url) else {
                panic!("{url} must be refused");
            };
            let message = err.to_string();
            assert!(
                !message.contains("s3c") && !message.contains("ret"),
                "{url}: {message}"
            );
            assert!(message.contains("signer:9000"), "{url}: {message}");
        }
    }

    /// The base URL is the parsed one. The text given can pass every check
    /// and still not be what a request can be built from, or name a signer
    /// the store already has a client for under another spelling.
    #[test]
    fn the_base_url_is_the_parsed_one_not_the_text_given() {
        for url in [
            "https://signer:9000",
            "https://signer:9000/",
            "https://signer:9000 ",
            " https://signer:9000",
            "https://Signer:9000",
            "HTTPS://SIGNER:9000//",
        ] {
            let signer = Web3Signer::new(url).unwrap_or_else(|err| panic!("{url:?}: {err}"));
            assert_eq!(signer.url(), "https://signer:9000", "{url:?}");
        }
        // A path prefix is the signer's own and is kept as written.
        assert_eq!(
            Web3Signer::new("https://signer:9000/Prefix/")
                .expect("builds")
                .url(),
            "https://signer:9000/Prefix"
        );
    }

    #[test]
    fn a_url_with_a_query_or_fragment_is_refused() {
        assert!(Web3Signer::new("https://signer:9000?token=abc").is_err());
        assert!(Web3Signer::new("https://signer:9000/#frag").is_err());
        assert!(Web3Signer::new("https://signer:9000/prefix").is_ok());
    }

    #[test]
    fn redaction_keeps_the_host_and_path_only() {
        assert_eq!(
            redact("https://user:pw@signer:9000/base?x=1#y"),
            "https://signer:9000/base"
        );
        assert_eq!(redact("signer:9000"), "signer:9000");
        assert_eq!(redact("a@b"), "b");
        // A `#` and a `/` inside the password: the `@` is found first.
        assert_eq!(
            redact("https://admin:p#ss@signer:9000"),
            "https://signer:9000"
        );
        assert_eq!(
            redact("https://admin:tok/en@signer:9000"),
            "https://signer:9000"
        );
    }

    /// A raw HTTP server answering every connection with `head` and then
    /// `chunks`, each a chunk of a chunked body, and then, with `end`, the
    /// final chunk; without it the connection stays open and silent. Plain
    /// threads, so nothing depends on the runtime's I/O features.
    fn raw_server(head: &'static str, chunks: Vec<Vec<u8>>, end: bool) -> String {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let chunks = chunks.clone();
                std::thread::spawn(move || {
                    let mut request = [0u8; 4096];
                    let _ = socket.read(&mut request);
                    let _ = socket.write_all(head.as_bytes());
                    for chunk in chunks {
                        let _ = socket.write_all(format!("{:x}\r\n", chunk.len()).as_bytes());
                        let _ = socket.write_all(&chunk);
                        let _ = socket.write_all(b"\r\n");
                    }
                    let _ = socket.flush();
                    if end {
                        let _ = socket.write_all(b"0\r\n\r\n");
                    } else {
                        std::thread::sleep(Duration::from_secs(60));
                    }
                });
            }
        });
        format!("http://{address}/")
    }

    const ERROR_HEAD: &str = "HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n";

    /// A failure whose body fills the bound in one chunk and then stalls is
    /// read at once: no wait for a chunk that never comes.
    #[tokio::test]
    async fn an_error_body_that_fills_the_bound_is_read_without_waiting_for_more() {
        let url = raw_server(ERROR_HEAD, vec![vec![b'e'; MAX_ERROR_BODY_BYTES]], false);
        let response = reqwest::get(&url).await.expect("answers");
        let (body, filled) = tokio::time::timeout(
            Duration::from_secs(5),
            read_bounded_body(response, MAX_ERROR_BODY_BYTES),
        )
        .await
        .expect("returns without waiting for the stalled rest")
        .expect("reads");
        assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
        assert!(filled);
    }

    /// A longer failure's body is cut at the bound, never held whole.
    #[tokio::test]
    async fn an_error_body_past_the_bound_is_cut_at_it() {
        let chunks = vec![
            vec![b'e'; 3 * 1024],
            vec![b'f'; 3 * 1024],
            vec![b'g'; 3 * 1024],
        ];
        let url = raw_server(ERROR_HEAD, chunks, true);
        let response = reqwest::get(&url).await.expect("answers");
        let (body, filled) = read_bounded_body(response, MAX_ERROR_BODY_BYTES)
            .await
            .expect("reads");
        assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
        assert!(filled);
        assert!(body[..3 * 1024].iter().all(|&b| b == b'e'));
        assert!(body[3 * 1024..].iter().all(|&b| b == b'f'));
        // A body under the bound is read whole, and says so.
        let url = raw_server(ERROR_HEAD, vec![b"short".to_vec()], true);
        let response = reqwest::get(&url).await.expect("answers");
        let (body, filled) = read_bounded_body(response, MAX_ERROR_BODY_BYTES)
            .await
            .expect("reads");
        assert_eq!((body.as_slice(), filled), (&b"short"[..], false));
    }

    const SUCCESS_HEAD: &str =
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n";

    /// A valid signature answer padded with trailing blanks to `len` bytes.
    fn signature_body(len: usize) -> Vec<u8> {
        let mut body =
            format!(r#"{{"signature":"0x{}"}}"#, "ab".repeat(BLS_SIGNATURE_SIZE)).into_bytes();
        assert!(body.len() <= len);
        body.resize(len, b' ');
        body
    }

    /// `sign` against a signer answering `body` as a whole 200 answer.
    async fn sign_against(body: Vec<u8>) -> Result<BlsSignature> {
        let chunks = body.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
        let url = raw_server(SUCCESS_HEAD, chunks, true);
        let signer = Web3Signer::new(&url).expect("a signer URL");
        let data = attestation_data();
        let request = SigningRequest::new(
            fork_info(),
            Root::repeat_byte(9),
            SigningBody::Attestation { attestation: &data },
        );
        tokio::time::timeout(
            Duration::from_secs(10),
            signer.sign(&BlsPubkey([0x11; 48]), &request),
        )
        .await
        .expect("answers in time")
    }

    /// A success's body of exactly the bound is whole, and its signature is
    /// used; one byte more is refused as too long.
    #[tokio::test]
    async fn a_success_body_of_exactly_the_bound_is_accepted_and_one_more_byte_is_not() {
        let signature = sign_against(signature_body(MAX_SUCCESS_BODY_BYTES))
            .await
            .expect("a body of exactly 65,536 bytes is accepted");
        assert_eq!(signature.0, [0xab; BLS_SIGNATURE_SIZE]);

        let err = sign_against(signature_body(MAX_SUCCESS_BODY_BYTES + 1))
            .await
            .expect_err("a body of 65,537 bytes is refused");
        let Error::Signing { reason, .. } = &err else {
            panic!("got {err:?}");
        };
        assert!(reason.contains("longer than 65536 bytes"), "{reason}");
    }
}
