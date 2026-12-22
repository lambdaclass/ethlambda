//! One error type for the crate.
//!
//! Variants are grouped by which layer raised them, because the recovery is
//! decided per layer: a beacon-node error means try the next node or skip the
//! duty, a keystore error at startup is fatal, and a signing error affects one
//! validator and never the rest. `Decode` sits with the beacon-node variants:
//! a response that fails to parse, or parses but makes no sense, is a symptom
//! of the node that sent it, not a separate layer. `Io` is deliberately
//! cross-cutting, since reading a keystore, a validator definitions file, or
//! any other config can fail this way; it carries the path so the caller does
//! not have to guess which file it was.

use ethlambda_types::beacon::primitives::{BlsPubkey, ValidatorIndex};

/// The EIP-2335 keystore schema version this client understands.
pub const EIP2335_KEYSTORE_VERSION: u64 = 4;

/// Why a beacon node request failed, classified at construction.
///
/// Failover and the duty loop need to tell a node that is down from one that
/// is merely slow. The concrete `reqwest::Error` is not carried in [`Error`]
/// because a test mock implementing `BeaconNodeApi` has to be able to
/// construct the same variant without ever holding a real HTTP error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconNodeFailure {
    /// The request outlived its timeout once connected.
    Timeout,
    /// The connection could not be established: refused, or not made within
    /// the connect timeout. Nothing was sent.
    Connect,
    /// The request could not be built (an invalid URL or header, say), so
    /// nothing was sent.
    Build,
    /// The request failed on its way out or back, after it may have left.
    Request,
    /// The response body could not be read.
    Body,
}

impl BeaconNodeFailure {
    /// Classify a `reqwest` failure.
    ///
    /// reqwest reports a connect timeout as both a connect error and a
    /// timeout. It is a connection never made, so the connect check comes
    /// first: [`Error::outcome_unknown`] counts it as definite.
    pub fn classify(error: &reqwest::Error) -> Self {
        if error.is_builder() {
            Self::Build
        } else if error.is_connect() {
            Self::Connect
        } else if error.is_timeout() {
            Self::Timeout
        } else if error.is_body() || error.is_decode() {
            Self::Body
        } else {
            Self::Request
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("beacon node {url} failed ({failure:?}): {detail}")]
    BeaconNode {
        url: String,
        failure: BeaconNodeFailure,
        detail: String,
    },
    #[error("every configured beacon node failed; last error: {0}")]
    AllBeaconNodesFailed(String),
    /// Every node failed a request, and at least one may have acted on it
    /// first: it timed out or broke once sent, or answered a 5xx. Raised for
    /// proposer preferences only, where whether a node may hold one decides
    /// whether it can be signed again (see `PreferencesService`).
    #[error("no beacon node confirmed the request, and one may have taken it; last error: {0}")]
    NoNodeConfirmed(String),
    /// A beacon node answered an HTTP error. `body` is what it wrote,
    /// bounded and on one line, and stays out of the message: it is logged
    /// only under `beacon_error` ([`Self::beacon_error`]), which every sink
    /// treats as outside text.
    #[error("beacon node returned {status}")]
    BeaconNodeStatus { status: u16, body: String },
    #[error("beacon node is syncing")]
    BeaconNodeSyncing,
    /// A signed blinded block was sent and the node's answer does not say
    /// whether it went out: a 5xx other than 503, or no answer once connected.
    ///
    /// Distinct from [`Self::BeaconNodeStatus`] and [`Self::BeaconNode`],
    /// which for this call mean a definite failure (a 4xx or a 503, or a
    /// connection never established: the block was not published; see
    /// `BeaconNodeApi::publish_blinded_block`). Here the node
    /// may have handed the block to its builder before failing, and the relay
    /// publishes on receipt, so the block may well be on the network. Nothing
    /// can safely be retried: the slot is signed, and a second block for it
    /// would be an equivocation. `status` is `None` for a transport failure.
    ///
    /// Classified retryable like the other beacon-node errors, but that governs
    /// only whether the next duty is attempted, not this block: it is never
    /// sent again.
    ///
    /// `detail` is this client's account; what the node wrote, when it
    /// answered, is `body`, logged only under `beacon_error`.
    #[error(
        "the beacon node did not confirm the blinded block (it may still be published): {detail}"
    )]
    BlindedUnconfirmed {
        status: Option<u16>,
        detail: String,
        body: Option<String>,
    },
    /// The slot's attestation work ran past the end of the slot and was
    /// abandoned.
    ///
    /// Distinct from the beacon-node failures above even though a hung node is
    /// the usual cause: those describe one request, this describes the duty as
    /// a whole giving up. Retryable, in the sense that the next slot's duty
    /// should still be attempted, which is all `is_retryable` governs; the
    /// abandoned attestation itself is never retried, by design.
    #[error("attestation duty for slot {slot} ran past the end of its slot")]
    AttestationDeadline { slot: u64 },
    /// The slot's proposal ran past its deadline, the point attesters stop
    /// waiting for a block, before its block was published, and was
    /// abandoned. Also what a self-built gloas block's envelope fails with
    /// when that deadline passes before its signing key is looked up, after
    /// the block is out: that fails the envelope alone, not the proposal (see
    /// `ProposalService::propose_by`). Signing and publishing the envelope are
    /// bounded by [`Self::RevealDeadline`] instead.
    ///
    /// The proposal counterpart of [`Self::AttestationDeadline`], and
    /// retryable in the same sense only. Never raised once a blinded block is
    /// signed: its publish goes on past the deadline (see
    /// `ProposalService::propose_by`).
    #[error("proposal for slot {slot} ran past the point attesters stop waiting for its block")]
    ProposalDeadline { slot: u64 },
    /// A self-built gloas block's signed envelope was still being published
    /// when the payload timeliness committee's vote for the slot fell due,
    /// and its publish was abandoned: past that point the committee has voted
    /// and revealing the payload can no longer keep it.
    #[error(
        "the envelope for slot {slot} was not published before the payload timeliness committee's deadline"
    )]
    RevealDeadline { slot: u64 },
    /// A self-built gloas block's envelope task panicked while signing or
    /// publishing it. Caught and reported like any other envelope failure,
    /// since the task outlives the proposal and nobody else would see it.
    #[error("revealing the envelope for slot {slot} panicked: {reason}")]
    RevealPanicked { slot: u64, reason: String },
    /// An epoch's duty refresh, run after the slot's block with a schedule
    /// already held, ran past the end of the slot it started in and was
    /// abandoned, so that a slow beacon node holds the duty loop for one slot
    /// at most. Retryable: the refresh runs again at the next slot. A refresh
    /// run with nothing held is never cut off (see `ahead_of_block`).
    #[error("duty refresh for epoch {epoch} ran past the end of slot {slot}")]
    DutyRefreshDeadline { epoch: u64, slot: u64 },
    /// Slashing protection refused to sign a block for this slot, or could not
    /// record it.
    ///
    /// Not a beacon-node failure and not retryable within the slot: a refusal
    /// gives the same answer again, and a record that could not be written
    /// needs an operator, not a retry. It is an error rather than a quiet `Ok`
    /// because either way the duty loop asked for something that was not
    /// signed, which is worth surfacing even though the block was correctly
    /// suppressed.
    #[error("refused to propose a block for slot {slot}: {reason}")]
    ProposalRefused { slot: u64, reason: String },
    #[error("beacon node returned an inconsistent response: {0}")]
    InconsistentResponse(String),
    /// `ethlambda voluntary-exit` refused to sign: the chain would refuse the
    /// exit too, for the reason given. Deterministic, like a proposal refusal.
    #[error("voluntary exit refused: {0}")]
    ExitRefused(String),
    #[error("malformed response: {0}")]
    Decode(String),
    /// A beacon node's JSON answer that did not decode, or a header whose
    /// value this client cannot use (a `Content-Type` it did not ask for, a
    /// fork it does not know, a boolean that is neither). `context` is this
    /// client's own account: what was being read, and serde's category, line
    /// and column, or the header's name and what it should have been.
    /// `remote` is serde's whole message, which can quote the node's own text
    /// (the whole of an unexpected string), or the header's value,
    /// credentials masked and bounded; it is never part of the error's
    /// message, and is logged only under `beacon_error`
    /// ([`Self::beacon_error`]). Retried like [`Self::Decode`].
    #[error("malformed response: {context}")]
    MalformedResponse { context: String, remote: String },
    /// The node's `/eth/v1/config/spec` was JSON, but not a spec this client
    /// can read: a required key absent or malformed. Unlike [`Self::Decode`],
    /// which a proxy answering for a node still booting also raises, this is
    /// the node's own answer, and asking again gives the same one.
    #[error("unreadable config/spec: {0}")]
    UnreadableSpec(String),
    /// The beacon node runs a preset this process cannot adopt: one with no
    /// values here, or a different one from what this process already runs.
    #[error("cannot run the beacon node's preset: {0}")]
    Preset(String),
    /// The client was configured with settings that cannot run together.
    /// The binary's flags refuse such a pair before [`crate::run`] is
    /// reached; this is what any other caller is told. Never retryable.
    #[error("conflicting configuration: {0}")]
    ConflictingConfig(String),

    #[error("keystore {path}: {reason}")]
    Keystore { path: String, reason: String },
    #[error("unsupported keystore version {0}, expected {EIP2335_KEYSTORE_VERSION}")]
    KeystoreVersion(u64),
    #[error("keystore password did not match the checksum")]
    KeystoreBadPassword,

    #[error("no signing key for validator {0:?}")]
    UnknownValidator(BlsPubkey),
    /// A remote signer did not produce the signature: it refused the message
    /// (its slashing protection), does not hold the key, answered badly, or
    /// could not be reached. A local key cannot raise this; its signing call
    /// cannot fail once the key has been resolved.
    ///
    /// Not retryable: it costs one signature, the duty that needed it logs
    /// and counts it, and none of its causes is something trying again
    /// within the slot would change.
    ///
    /// `reason` is this client's account; what a remote signer wrote back,
    /// when it answered, is `remote`, kept out of the message and logged only
    /// under `signer_error` ([`Self::signer_error`]).
    #[error("signing failed for {pubkey:?}: {reason}")]
    Signing {
        pubkey: BlsPubkey,
        reason: String,
        remote: Option<String>,
    },
    /// A remote signer's slashing protection refused the message: Web3Signer
    /// answered HTTP 412. The protection working, logged as `W-GUARD-001`
    /// rather than as a signing failure; told apart by the status alone,
    /// never by anything the signer wrote.
    #[error(
        "signing failed for {pubkey:?}: remote signer {signer} refused to sign: its slashing protection rejected the message"
    )]
    RemoteSlashingRefusal { pubkey: BlsPubkey, signer: String },
    /// Doppelganger protection has not cleared this key to sign an
    /// attestation, a block, a RANDAO reveal or an aggregate: it is still
    /// being checked, or a doppelganger was seen and the client is stopping.
    /// See [`crate::doppelganger`].
    ///
    /// Not retryable within the slot: the check clears a key at an epoch
    /// boundary, never mid-slot.
    #[error("doppelganger protection has not cleared {0:?} to sign")]
    DoppelgangerProtected(BlsPubkey),
    /// The beacon network saw these validators act in an epoch this client
    /// withheld their duties for, so another client is running their keys.
    /// What the client stops with. Never retryable: it takes an operator to
    /// find the other client.
    #[error(
        "doppelganger detected for validators {validators:?}: another client is running their \
         keys"
    )]
    DoppelgangerDetected { validators: Vec<ValidatorIndex> },
    /// The doppelganger check's task ended, which it only does by panicking.
    /// Its keys would stay withheld for the rest of the process with nothing
    /// saying why, so the client stops for its supervisor to restart, as it
    /// does for an unusable slashing-protection record. Never retryable.
    #[error("the doppelganger check stopped: {reason}")]
    DoppelgangerCheckStopped { reason: String },
    /// The beacon node chain check's task ended, which it only does by
    /// panicking. No node it took out would be let back in and no later fork
    /// followed, so the client stops for its supervisor to restart, as it
    /// does when the doppelganger check stops. Never retryable.
    #[error("the beacon node chain check stopped: {reason}")]
    ChainCheckStopped { reason: String },
    /// The chain reports these loaded validators slashed, and
    /// `--shut-down-when-slashed` asked for that to stop the client. What it
    /// stops with, and what `ethlambda validator` exits with
    /// [`crate::slashed::EXIT_CODE`] for. Never retryable: every start finds
    /// the same keys slashed, and the cause takes an operator to find.
    #[error(
        "validators {validators:?} are slashed, and --shut-down-when-slashed stops the client for \
         it"
    )]
    ValidatorSlashed { validators: Vec<ValidatorIndex> },

    /// The slashing-protection record could not be opened, read or written,
    /// or refuses to start: a key with no record, another chain's record,
    /// another process holding it.
    ///
    /// Never retryable: every one of these means nothing may be signed until
    /// an operator looks.
    #[error("slashing protection {path}: {reason}")]
    SlashingProtection { path: String, reason: String },
    /// The record cannot be reached at all, as opposed to a record that
    /// answered: its lock is poisoned because an access panicked while
    /// holding it, it stayed held past the wait, or the runtime is shutting
    /// down under the blocking task.
    ///
    /// Kept apart from `SlashingProtection` and `Io` because the remedy
    /// differs: those name a file to look at, this one names a process to
    /// restart. A poisoned lock is a bug, never a disk, and it stays poisoned
    /// for the life of the process. Only attestations and proposals consult
    /// the record, so those are what it refuses from then on; the other
    /// duties would go on signing, which is why the client stops as soon as
    /// the poisoning is seen, for its supervisor to restart (see
    /// `slashing_protection::SharedProtection`). Never retryable.
    #[error("slashing protection is unusable: {reason}")]
    SlashingProtectionUnusable { reason: String },

    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// A durable write that replaced its file but could not flush the
    /// directory, so the new file is what a reader sees now and may not be
    /// what survives a power loss (see `secure_fs::DurableWriteError`).
    #[error(
        "{path}: written, but the directory could not be flushed, so the write may not survive a \
         power loss: {source}"
    )]
    Unflushed {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

impl Error {
    /// Whether a request that failed with this may still have been acted on
    /// by the node: no answer came once it was sent (a timeout, a broken
    /// connection, an unreadable body), or a 5xx other than 503 said it failed
    /// partway. A 4xx, a 503, a syncing node, a connection never made and a
    /// request never built are definite: the node did not take it.
    pub fn outcome_unknown(&self) -> bool {
        match self {
            Self::NoNodeConfirmed(_) | Self::BlindedUnconfirmed { .. } => true,
            Self::BeaconNode { failure, .. } => !matches!(
                failure,
                BeaconNodeFailure::Connect | BeaconNodeFailure::Build
            ),
            Self::BeaconNodeStatus { status, .. } => *status >= 500 && *status != 503,
            _ => false,
        }
    }

    /// Whether the duty loop should try again rather than give up.
    ///
    /// The distinction the loop needs every slot: a beacon node that is down,
    /// syncing or answering badly will likely answer correctly later, so the
    /// duty is skipped and retried. A bad keystore or an unknown validator will
    /// not fix itself, and retrying only hides it.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::BeaconNode { .. }
            | Self::AllBeaconNodesFailed(_)
            | Self::NoNodeConfirmed(_)
            | Self::BeaconNodeStatus { .. }
            | Self::BeaconNodeSyncing
            | Self::BlindedUnconfirmed { .. }
            | Self::InconsistentResponse(_)
            | Self::AttestationDeadline { .. }
            | Self::ProposalDeadline { .. }
            | Self::RevealDeadline { .. }
            | Self::RevealPanicked { .. }
            | Self::DutyRefreshDeadline { .. }
            | Self::Decode(_)
            | Self::MalformedResponse { .. } => true,
            // A refusal repeats itself, and a record that could not be written
            // needs an operator: retrying within the slot helps neither.
            // The node's preset does not change under a running client.
            Self::ProposalRefused { .. }
            | Self::ExitRefused(_)
            | Self::Preset(_)
            | Self::ConflictingConfig(_)
            | Self::UnreadableSpec(_)
            | Self::Keystore { .. }
            | Self::KeystoreVersion(_)
            | Self::KeystoreBadPassword
            | Self::UnknownValidator(_)
            | Self::Signing { .. }
            | Self::RemoteSlashingRefusal { .. }
            | Self::DoppelgangerProtected(_)
            | Self::DoppelgangerDetected { .. }
            | Self::DoppelgangerCheckStopped { .. }
            | Self::ChainCheckStopped { .. }
            | Self::ValidatorSlashed { .. }
            | Self::SlashingProtection { .. }
            | Self::SlashingProtectionUnusable { .. }
            | Self::Io { .. }
            | Self::Unflushed { .. } => false,
        }
    }
}

impl Error {
    /// A remote signer's slashing protection refused the message (Web3Signer
    /// answered HTTP 412): logged as `W-GUARD-001`, the protection working,
    /// rather than as a signing failure (`E-SIGN-001`).
    pub fn is_remote_slashing_refusal(&self) -> bool {
        matches!(self, Self::RemoteSlashingRefusal { .. })
    }

    /// What a remote signer wrote back, for the `signer_error` field: never
    /// part of the error's message.
    pub fn signer_error(&self) -> Option<&str> {
        match self {
            Self::Signing { remote, .. } => remote.as_deref(),
            _ => None,
        }
    }

    /// What a beacon node wrote back, for the `beacon_error` field: never
    /// part of the error's message.
    pub fn beacon_error(&self) -> Option<&str> {
        match self {
            Self::BeaconNodeStatus { body, .. } => Some(body),
            Self::MalformedResponse { remote, .. } => Some(remote),
            Self::BlindedUnconfirmed { body, .. } => body.as_deref(),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    /// A request reqwest could not build never left, so no node can have
    /// taken it: a preference that failed so is signed afresh, not kept.
    #[test]
    fn a_request_never_built_is_a_definite_failure() {
        let err = reqwest::Client::new()
            .get("not a url")
            .build()
            .expect_err("a URL without a scheme does not build");
        let failure = BeaconNodeFailure::classify(&err);
        assert_eq!(failure, BeaconNodeFailure::Build);

        let failed = Error::BeaconNode {
            url: "not a url".to_string(),
            failure,
            detail: err.to_string(),
        };
        assert!(!failed.outcome_unknown());
    }
}
