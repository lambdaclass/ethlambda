//! Checkpoint sync for both chains: `ethlambda node` against a lean peer's
//! `/lean/v0/…` API ([`fetch_anchor_with_retry`]), and `ethlambda beacon`
//! against a Beacon API server's finalized state and block-by-slot endpoints
//! ([`fetch_beacon_anchor_with_retry`]), plus a gloas anchor's execution
//! payload envelope ([`fetch_anchor_envelope`]).
//!
//! The URL cleaning, the base-URL trim and the "try each URL, first success
//! wins" fan-out below are shared by both paths. They were a
//! `checkpoint_common` module while `crate::beacon` also read genesis metadata
//! as JSON off the same `--checkpoint-sync-url` list. The network carries its
//! genesis values itself now, so that module has folded back in here.
//!
//! The HTTP client is built here for a reason that outlived that split: a
//! finalized `State` is large enough to need a connect timeout plus an
//! inactivity read timeout, where a plain total timeout would kill a healthy
//! slow transfer.
//!
//! The lean path fetches the state and then the block, from endpoints that each
//! mean "whatever is finalized right now", so the peer can advance
//! finalization between the two requests. That is what
//! [`fetch_finalized_anchor`]'s retry loop (via [`try_checkpoint_url`]) is
//! for. Sequential rather than concurrent so both chains run one shape: the
//! beacon path cannot issue its block request until it has read the anchor
//! block's slot off the state.

use std::future::Future;
use std::time::Duration;

use ethlambda_p2p::MAX_PAYLOAD_SIZE;
use ethlambda_p2p::beacon::decode;
use ethlambda_state_transition::beacon::fork_choice::{self, verify_effective_balances};
use ethlambda_state_transition::beacon::weak_subjectivity::{
    WeakSubjectivityError, checkpoint_block_root, compute_weak_subjectivity_period,
    is_within_weak_subjectivity_period,
};
use ethlambda_storage::{AnchorProvenance, WeakSubjectivityRows};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::shared::Checkpoint as BeaconCheckpoint;
use ethlambda_types::beacon::containers::{
    BeaconBlockHeader, BeaconState, SignedBeaconBlock, gloas,
};
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::Root;
use ethlambda_types::block::SignedBlock;
use ethlambda_types::genesis::{GenesisMismatch, verify_state_genesis};
use ethlambda_types::primitives::HashTreeRoot as _;
use ethlambda_types::state::{State, anchor_pair_is_consistent};
use libssz::{DecodeError, SszDecode};
use reqwest::Client;
use tracing::{error, info, warn};

/// Timeout for establishing the HTTP connection to the checkpoint peer.
/// Fail fast if the peer is unreachable.
const CHECKPOINT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout for reading data during body download.
/// This is an inactivity timeout - it resets on each successful read.
const CHECKPOINT_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest state body read from a checkpoint provider, on either chain:
/// 1 GiB.
///
/// A state has no wire limit of its own: it is only ever served over HTTP, and
/// its SSZ type's bound is a registry of 2^40 validators. So this is headroom
/// rather than a protocol value: mainnet's state is around 300 MiB and grows by
/// 121 bytes and a balance per validator, while a provider that never ends its
/// body can no longer fill this node's memory.
const MAX_BEACON_STATE_BYTES: usize = 1024 * 1024 * 1024;

/// The largest block or execution payload envelope body read from a checkpoint
/// provider, on either chain: the most one takes on the wire, where a larger
/// one could not have been gossiped or synced.
const MAX_BLOCK_BYTES: usize = MAX_PAYLOAD_SIZE;

/// Path of the finalized-state endpoint (relative to the peer's API base URL).
const FINALIZED_STATE_PATH: &str = "/lean/v0/states/finalized";

/// Path of the finalized-block endpoint (relative to the peer's API base URL).
const FINALIZED_BLOCK_PATH: &str = "/lean/v0/blocks/finalized";

/// Path of the finalized-state endpoint on a Beacon API server.
///
/// `finalized` resolves to the state at the finalized checkpoint's epoch
/// boundary, which may be a slot with no block in it. See
/// [`fetch_beacon_anchor`].
const BEACON_FINALIZED_STATE_PATH: &str = "/eth/v2/debug/beacon/states/finalized";

/// Path of the state-by-slot endpoint on a Beacon API server, the same one
/// [`BEACON_FINALIZED_STATE_PATH`] names a state of by checkpoint.
fn beacon_state_path(slot: u64) -> String {
    format!("/eth/v2/debug/beacon/states/{slot}")
}

/// Path of the block-by-slot endpoint on a Beacon API server.
fn beacon_block_path(slot: u64) -> String {
    format!("/eth/v2/beacon/blocks/{slot}")
}

/// Path of the execution-payload-envelope endpoint on a Beacon API server, for
/// the block at `root`.
fn beacon_envelope_path(root: Root) -> String {
    format!("/eth/v1/beacon/execution_payload_envelopes/0x{root:x}")
}

/// Maximum attempts to refetch the anchor pair if the state and block roots don't match.
const MAX_ANCHOR_FETCH_ATTEMPTS: u32 = 3;

/// Delay between anchor fetch attempts.
const ANCHOR_FETCH_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Fixed backoff between checkpoint-sync attempts.
const CHECKPOINT_RETRY_BACKOFF: Duration = Duration::from_secs(5);

/// Maximum checkpoint-sync attempts before the process gives up, giving a
/// slow-to-boot peer time to become reachable. Attempts stay within Hive's
/// client-startup budget when each one fails fast.
const MAX_CHECKPOINT_ATTEMPTS: u32 = 5;

/// Strip one trailing slash, so `{base}{path}` never doubles one.
fn trim_trailing_slash(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// Trim whitespace from each URL and drop any that become empty.
///
/// A shell expanding an unset variable into `--checkpoint-sync-url ""` is an
/// easy way to end up with an empty string in the list; treating it as a URL
/// worth dialing is never useful.
pub(crate) fn clean_urls<I>(urls: I) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    urls.into_iter()
        .map(|url| url.as_ref().trim().to_string())
        .filter(|url| !url.is_empty())
        .collect()
}

/// Try each URL in turn, stopping at the first success.
///
/// `attempt` receives the URL (owned, not borrowed: a closure returning a
/// future can't hand back one that borrows its own argument, since `Fut` is a
/// single associated type rather than one per call; cloning a handful of
/// short strings is a cheap way around that) and whether another one remains
/// after it, so the caller can word a "trying next" vs. "no more URLs" log
/// without this function knowing what logging looks like on either side.
/// `on_exhausted` turns whatever `attempt` left behind into the error to
/// return: it is called with `None` only when `urls` was empty to begin with,
/// and with `Some(the last error)` once every URL has been tried and failed.
async fn try_urls_in_order<T, E, Fut>(
    urls: &[String],
    mut attempt: impl FnMut(String, bool) -> Fut,
    on_exhausted: impl FnOnce(Option<E>) -> E,
) -> Result<T, E>
where
    Fut: Future<Output = Result<T, E>>,
{
    let mut iter = urls.iter().peekable();
    let mut last_err = None;
    while let Some(url) = iter.next() {
        let has_more = iter.peek().is_some();
        match attempt(url.clone(), has_more).await {
            Ok(value) => return Ok(value),
            Err(err) => last_err = Some(err),
        }
    }
    Err(on_exhausted(last_err))
}

#[derive(Debug, thiserror::Error)]
pub enum CheckpointSyncError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// The provider's answer is longer than anything it could rightly hold:
    /// by its own `Content-Length`, or once that many bytes had arrived. Read
    /// no further, and the next URL is asked.
    #[error("the response is {length} bytes or more, past the {limit} read from a provider")]
    ResponseTooLarge { limit: usize, length: u64 },
    #[error("SSZ deserialization failed: {0:?}")]
    SszDecode(DecodeError),
    #[error("checkpoint state slot cannot be 0")]
    SlotIsZero,
    #[error("checkpoint state has no validators")]
    NoValidators,
    #[error("checkpoint state does not match the configured genesis: {0}")]
    Genesis(#[from] GenesisMismatch),
    /// Reading the persisted store failed. Startup aborts: the operator has
    /// to point at the right data directory or remove it.
    #[error("failed to load persisted DB state: {0}")]
    DbState(#[from] ethlambda_storage::Error),
    /// The data directory holds the other chain. Refusing to touch it is
    /// deliberate: re-initializing on top would leave the foreign blocks in
    /// place, and they are reachable through the slot-indexed reads that serve
    /// `BlocksByRange`.
    #[error(
        "data directory holds a {found:?} chain, not a {expected:?} one; \
         wipe it or switch sub-command"
    )]
    WrongChain {
        expected: ethlambda_storage::Chain,
        found: ethlambda_storage::Chain,
    },
    /// The directory is for the right chain, but the network config supplied
    /// this run disagrees with the one it was initialized with in a way the
    /// directory's contents rule out: most likely a fork epoch was moved onto
    /// or off an epoch the directory already processed. A changed fork epoch
    /// leaves genesis time and the validators root untouched, so it survives
    /// the checks above, while putting this node on a different chain from
    /// its peers from that epoch on. A fork rescheduled ahead of everything
    /// the directory holds is not this error; the resume adopts it.
    #[error(
        "this data directory was initialized with a different configuration ({difference}); \
         delete it or point --data-dir elsewhere"
    )]
    ConfigChanged { difference: String },
    #[error("finalized slot cannot exceed state slot")]
    FinalizedExceedsStateSlot,
    #[error("justified slot cannot precede finalized slot")]
    JustifiedPrecedesFinalized,
    #[error("justified and finalized at same slot must have matching roots")]
    JustifiedFinalizedRootMismatch,
    #[error("block header slot exceeds state slot")]
    BlockHeaderSlotExceedsState,
    #[error("block header at finalized slot must match finalized root")]
    BlockHeaderFinalizedRootMismatch,
    #[error("block header at justified slot must match justified root")]
    BlockHeaderJustifiedRootMismatch,
    #[error("anchor block does not match anchor state")]
    AnchorPairingMismatch,
    /// Startup refused the anchor outright because this build cannot follow
    /// its fork yet (currently only gloas): a real anchor, not a peer serving
    /// a mismatched pair, so it is named separately from
    /// [`Self::AnchorPairingMismatch`] rather than folded into it.
    #[error(
        "this build cannot follow {fork} yet; the anchor is at {fork} and nothing past this \
         point will import until that support lands"
    )]
    UnsupportedFork {
        fork: ethlambda_types::beacon::fork::ForkName,
    },
    #[error("no checkpoint urls configured")]
    NoCheckpointUrls,
    #[error("failed to insert anchor signed block into store")]
    StoreInsertSignedBlock,
    /// The data directory refused the beacon anchor's rows. Named apart from
    /// [`Self::AnchorPairingMismatch`], which sends the operator after the
    /// peer when the fault is a full or read-only disk.
    #[error("failed to write the anchor to the data directory: {0}")]
    AnchorWrite(Box<dyn std::error::Error + Send + Sync>),
    /// The beacon anchor's genesis or clock does not fit the milliseconds the
    /// store keeps time in. Carries the expression that overflowed: the pair
    /// may well match, so [`Self::AnchorPairingMismatch`] would name the wrong
    /// fault.
    #[error("anchor clock overflows milliseconds: {0}")]
    AnchorClockOverflow(&'static str),
    /// `get_forkchoice_store` checks the same pair of forks; reaching it here
    /// first lets the error name the peer that served the mismatched pair,
    /// and keeps a peer problem out of a function whose other errors mean the
    /// specification was violated. Not raised for a state upgraded over the
    /// empty slots past its block (`fork_choice::verify_anchor_forks`).
    #[error("anchor state is at {state} but the anchor block is at {block}")]
    AnchorForkMismatch {
        state: ethlambda_types::beacon::fork::ForkName,
        block: ethlambda_types::beacon::fork::ForkName,
    },
    #[error("peer served no block at the anchor slot {slot}")]
    AnchorBlockMissing { slot: u64 },
    // Only a built-in network reaches this: a `--network <dir>` network
    // anchors at the directory's own `genesis.ssz`. Every built-in network is
    // a live chain and this follower imports nothing at startup, so anchoring
    // there would park it at slot 0 while claiming to follow it.
    #[error(
        "a built-in network has no genesis-sync path, so a fresh data directory needs \
         --checkpoint-sync-url; a network loaded with --network <dir> anchors at its own \
         genesis.ssz instead"
    )]
    BeaconGenesisSync,
    /// The buffer served for the finalized beacon state is too short to hold
    /// the slot at its fixed offset, so no fork could even be resolved before
    /// decoding could be attempted. Carries `slot_from_ssz`'s own error, which
    /// is always an `InvalidByteLength` naming the offset it expected against
    /// the length it got.
    #[error("beacon state buffer too short to read its slot: {0:?}")]
    BeaconStateSlotDecode(ethlambda_types::beacon::error::Error),
    /// The beacon state did not decode as the fork its own slot named.
    /// Separate from [`CheckpointSyncError::BeaconStateSlotDecode`], whose
    /// slot read already succeeded: the fork is known by this point, and
    /// "decoded as the wrong fork" is the failure mode that actually matters
    /// here, so it is kept rather than discarded along with the rest of
    /// `ethlambda-types`' own decode error.
    #[error("beacon state did not decode as {fork}: {source:?}")]
    BeaconStateDecode {
        fork: ethlambda_types::beacon::fork::ForkName,
        source: ethlambda_types::beacon::error::Error,
    },
    /// The beacon block at `slot` did not decode. Reuses the gossip path's
    /// decoder, which resolves and discards its own fork internally and
    /// collapses every libssz failure into one `Ssz` variant alongside
    /// `Truncated`/`UnknownTopic`, so its own [`decode::DecodeError`] is the
    /// most detail available at this call site. Named `err` rather than
    /// `source`: that type does not implement `std::error::Error`, and
    /// thiserror would otherwise require it to for the automatic
    /// `Error::source()` a field literally named `source` gets.
    #[error("beacon block at slot {slot} did not decode: {err}")]
    BeaconBlockDecode { slot: u64, err: decode::DecodeError },
    /// The anchor state is older than its weak subjectivity period allows a
    /// node to start from (phase0 `weak-subjectivity.md`, "Checking for Stale
    /// Weak Subjectivity Checkpoint"): past it, the validator set may have
    /// turned over enough that a conflicting chain was finalized without its
    /// stake being slashable. A stale peer is skipped for the next URL.
    #[error(
        "checkpoint state at epoch {state_epoch} is past its weak subjectivity period of \
         {ws_period} epochs at the current epoch {current_epoch}; a node must not start from it"
    )]
    StaleCheckpoint {
        state_epoch: u64,
        ws_period: u64,
        current_epoch: u64,
    },
    /// The anchor state is at a slot the wall clock has not reached. No
    /// finalized state is: a provider serving one is misconfigured, on another
    /// clock or lying, and its state would pass the weak subjectivity period,
    /// which bounds a state's age and says nothing of one from the future. The
    /// peer is skipped for the next URL.
    #[error(
        "checkpoint state at slot {state_slot} is in the future: the current slot is \
         {current_slot}"
    )]
    FutureCheckpoint { state_slot: u64, current_slot: u64 },
    /// The anchor state holds an effective balance no state transition leaves,
    /// or balances whose sum is past `u64::MAX`, so fork choice could not
    /// weigh a vote by it. The peer is skipped for the next URL.
    #[error("the anchor state's validator balances are impossible: {0}")]
    ImpossibleBalances(#[source] ethlambda_types::beacon::error::Error),
    /// The weak subjectivity checks have no answer for the anchor state.
    #[error("weak subjectivity check failed: {0}")]
    WeakSubjectivity(#[from] WeakSubjectivityError),
    /// The chain this start would run on contradicts the
    /// `--weak-subjectivity-checkpoint`: it holds another block at the
    /// checkpoint's epoch than the checkpoint names (a resumed data
    /// directory's finalized chain or head, the chain of a checkpoint its
    /// fork choice starts from or realizes next, or a network's genesis), or,
    /// once the checkpoint's block is in the directory, a block fork choice
    /// starts from, realizes next or holds as its head that is not on the
    /// way to it.
    #[error(
        "this start's chain holds block {found:?}, which contradicts the weak subjectivity \
         checkpoint {expected:?} at epoch {epoch}"
    )]
    WeakSubjectivityCheckpointConflict {
        epoch: u64,
        expected: Root,
        found: Root,
    },
    /// The state a checkpoint sync provider served is not the
    /// `--weak-subjectivity-checkpoint`'s own: a state at another slot than
    /// the checkpoint epoch's first, one whose latest block is another root,
    /// or one whose latest block header, at the state's own slot, already
    /// carries a state root (the specification leaves it zero there, and the
    /// checkpoint's root must commit to this state, not to a root the
    /// provider wrote in). Checkpoint sync starts only from the trusted
    /// checkpoint itself, never from a state that merely says, through block
    /// roots it supplies itself, that the checkpoint is an ancestor.
    #[error(
        "the checkpoint provider's state is {anchor_root:?}:{anchor_epoch} (slot \
         {anchor_slot}), not the weak subjectivity checkpoint {expected_root:?}:\
         {expected_epoch}; checkpoint sync starts only from that checkpoint's own state"
    )]
    WeakSubjectivityCheckpointMismatch {
        expected_epoch: u64,
        expected_root: Root,
        anchor_epoch: u64,
        anchor_slot: u64,
        anchor_root: Root,
    },
    /// An anchor state at `boundary_slot`, the first slot of `epoch`, that
    /// was advanced past its latest block at `block_slot` through empty
    /// slots. That block's header commits to the block's own post-state, not
    /// to this state, so no `--weak-subjectivity-checkpoint` root vouches for
    /// the state's bytes. Either the checkpoint sync provider's state at the
    /// checkpoint's epoch, which needs a checkpoint whose epoch's first slot
    /// holds a block, or the anchor a resumed data directory was checkpoint
    /// synced from without the flag, every later state of which derives from
    /// that unchecked one, which needs a fresh data directory synced from the
    /// checkpoint.
    #[error(
        "the anchor state at slot {boundary_slot}, the first of epoch {epoch}, was advanced \
         past its latest block at slot {block_slot}, so no weak subjectivity checkpoint root \
         commits to it; checkpoint sync a fresh data directory from a checkpoint whose \
         epoch's first slot holds a block"
    )]
    WeakSubjectivitySkippedBoundarySlot {
        epoch: u64,
        boundary_slot: u64,
        block_slot: u64,
    },
    /// The anchor this start would run from cannot confirm the
    /// `--weak-subjectivity-checkpoint`: an epoch whose first slot is past
    /// `u64::MAX`; a resumed data directory whose chain cannot say which
    /// block it holds at the checkpoint's epoch (it begins after that epoch's
    /// first slot, or a block on the way there is missing), whose checkpoint
    /// sync anchor block it cannot find, or whose finality is not where an
    /// earlier start that confirmed a checkpoint found it; or a network's
    /// genesis state that is not at slot 0. The node does not start rather
    /// than run unchecked.
    #[error(
        "the weak subjectivity checkpoint at epoch {checkpoint_epoch} cannot be confirmed: {reason}"
    )]
    WeakSubjectivityCheckpointUnconfirmed {
        checkpoint_epoch: u64,
        reason: String,
    },
    /// The system clock reads a time before the unix epoch, so there is no
    /// current epoch to hold an anchor's weak subjectivity period to.
    #[error("the system clock reads before the unix epoch; cannot tell the current epoch")]
    ClockBeforeUnixEpoch,
}

/// Build the HTTP client used for checkpoint sync fetches.
///
/// Uses two-phase timeout strategy:
/// - Connect timeout (15s): Fails quickly if peer is unreachable
/// - Read timeout (15s): Inactivity timeout that resets on each read
///
/// Note: We use a read timeout (via `.read_timeout()`) instead of a total download
/// timeout to automatically detect stalled downloads. This allows large states
/// to be downloaded successfully as long as data keeps flowing, while still
/// failing fast if the connection stalls. A plain total timeout would
/// disconnect even for valid downloads if the state is simply too large to
/// transfer within the time limit.
pub(crate) fn build_client() -> Result<Client, CheckpointSyncError> {
    Ok(Client::builder()
        // rustls, not whatever backend reqwest's unified features pick (#944).
        .use_rustls_tls()
        .connect_timeout(CHECKPOINT_CONNECT_TIMEOUT)
        .read_timeout(CHECKPOINT_READ_TIMEOUT)
        .build()?)
}

/// Read `response`'s body, of at most `limit` bytes.
///
/// A body whose `Content-Length` is past `limit` is refused before any of it is
/// read, and one that says nothing, or less than it sends, as soon as the bytes
/// that arrived are ([`CheckpointSyncError::ResponseTooLarge`]). So a provider
/// can make this hold `limit` bytes and no more, however long it keeps sending.
async fn read_bounded(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, CheckpointSyncError> {
    let too_large = |length: u64| CheckpointSyncError::ResponseTooLarge { limit, length };
    let declared = response.content_length().unwrap_or(0);
    let capacity = usize::try_from(declared)
        .ok()
        .filter(|&declared| declared <= limit)
        .ok_or(too_large(declared))?;
    // At most `limit`, and the length a body that keeps its word needs, so a
    // state of hundreds of megabytes is not copied as it grows.
    let mut body = Vec::with_capacity(capacity);
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - body.len() {
            return Err(too_large(body.len() as u64 + chunk.len() as u64));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch an `application/octet-stream` body of at most `limit` bytes from `url`
/// ([`read_bounded`]) and decode it with `decode`.
///
/// Takes a closure rather than returning the bytes so that they are dropped as
/// soon as they are decoded: a mainnet `BeaconState` is hundreds of megabytes,
/// and a caller holding them would double what is resident.
async fn fetch_decoded<T>(
    client: &Client,
    url: &str,
    limit: usize,
    decode: impl FnOnce(&[u8]) -> Result<T, CheckpointSyncError>,
) -> Result<T, CheckpointSyncError> {
    let response = client
        .get(url)
        .header("Accept", "application/octet-stream")
        .send()
        .await?
        .error_for_status()?;

    decode(&read_bounded(response, limit).await?)
}

/// Fetch and SSZ-decode an `application/octet-stream` body of at most `limit`
/// bytes from `url`, for a container whose shape does not depend on a fork.
async fn fetch_ssz<T: SszDecode>(
    client: &Client,
    url: &str,
    limit: usize,
) -> Result<T, CheckpointSyncError> {
    fetch_decoded(client, url, limit, |bytes| {
        T::from_ssz_bytes(bytes).map_err(CheckpointSyncError::SszDecode)
    })
    .await
}

/// Normalize a checkpoint-sync URL to a base URL.
///
/// Operators historically pass the full state URL (e.g.
/// `http://peer:5052/lean/v0/states/finalized`) via `--checkpoint-sync-url`.
/// The new contract is a base URL (`http://peer:5052`) so we can derive both
/// the state and block endpoints. To avoid breaking existing devnet scripts,
/// strip a trailing legacy path if present, on top of the trailing-slash trim
/// [`trim_trailing_slash`] applies.
// TODO: remove this and use the full URL
fn normalize_base_url(url: &str) -> &str {
    // Trim trailing slashes FIRST so that the legacy-suffix strip succeeds on
    // inputs like `…/lean/v0/states/finalized/`; otherwise we'd leave the
    // state path embedded in the "base URL" and double-prefix every request.
    let trimmed = trim_trailing_slash(url);
    trimmed
        .strip_suffix(FINALIZED_STATE_PATH)
        .unwrap_or(trimmed)
}

/// Fetch the finalized state from a checkpoint peer and verify it
/// against the local genesis configuration.
async fn fetch_finalized_state(
    client: &Client,
    base_url: &str,
    expected_genesis_time: u64,
    expected_genesis_validators_root: Root,
) -> Result<State, CheckpointSyncError> {
    let url = format!("{base_url}{FINALIZED_STATE_PATH}");
    let state: State = fetch_ssz(client, &url, MAX_BEACON_STATE_BYTES).await?;

    verify_checkpoint_state(&state)?;

    // Then the genesis identity, through the check the resume path and the
    // beacon path also run, so all three agree on what makes a state ours.
    // It takes a `BeaconState`, so the lean state moves into that wrapper and
    // straight back out of it; a move, not a copy.
    let state = BeaconState::Lean(state);
    let verdict = verify_state_genesis(
        &state,
        expected_genesis_time,
        expected_genesis_validators_root,
    );
    let BeaconState::Lean(state) = state else {
        unreachable!("the variant constructed one line above")
    };
    verdict?;

    Ok(state)
}

/// Fetch the finalized signed block from a checkpoint peer.
async fn fetch_finalized_block(
    client: &Client,
    base_url: &str,
) -> Result<SignedBlock, CheckpointSyncError> {
    let url = format!("{base_url}{FINALIZED_BLOCK_PATH}");
    fetch_ssz(client, &url, MAX_BLOCK_BYTES).await
}

/// Fetch the finalized state, then the finalized block, and verify they pair.
///
/// If the peer advances finalization between the two requests the pairing will
/// not hold; the caller is expected to retry.
pub async fn fetch_finalized_anchor(
    url: &str,
    expected_genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(State, SignedBlock), CheckpointSyncError> {
    let base_url = normalize_base_url(url);
    let client = build_client()?;

    // State first, then the block, sequentially. It is the order the beacon
    // path needs, since that one addresses the block by a slot read off the
    // state, and running one shape on both chains is worth more than the
    // window the concurrent fetch saved. Both endpoints answer "whatever is
    // finalized right now", so the peer can still advance finalization
    // between them; `try_checkpoint_url` retries that.
    let mut state = fetch_finalized_state(
        &client,
        base_url,
        expected_genesis_time,
        genesis_validators_root,
    )
    .await?;
    let signed_block = fetch_finalized_block(&client, base_url).await?;

    // Strictly mirrors the invariants `Store::get_forkchoice_store` asserts —
    // header equality, state self-consistency, and `block.state_root` equal
    // to the canonical tree-hash root of the state.
    if !anchor_pair_is_consistent(&mut state, &signed_block.message) {
        return Err(CheckpointSyncError::AnchorPairingMismatch);
    }

    Ok((state, signed_block))
}

/// Verify a downloaded checkpoint state is structurally valid.
///
/// Says nothing about which network the state belongs to; that is
/// [`verify_state_genesis`]'s job, and the caller runs both.
fn verify_checkpoint_state(state: &State) -> Result<(), CheckpointSyncError> {
    // Slot sanity check. Checkpoint-specific: unlike a state loaded from our
    // own data directory, a downloaded anchor at genesis is never legitimate.
    if state.slot == 0 {
        return Err(CheckpointSyncError::SlotIsZero);
    }

    // Validators exist
    if state.validators.is_empty() {
        return Err(CheckpointSyncError::NoValidators);
    }

    // Finalized slot sanity
    if state.latest_finalized.slot > state.slot {
        return Err(CheckpointSyncError::FinalizedExceedsStateSlot);
    }

    // Justified must be at or after finalized
    if state.latest_justified.slot < state.latest_finalized.slot {
        return Err(CheckpointSyncError::JustifiedPrecedesFinalized);
    }

    // If justified and finalized are at same slot, roots must match
    if state.latest_justified.slot == state.latest_finalized.slot
        && state.latest_justified.root != state.latest_finalized.root
    {
        return Err(CheckpointSyncError::JustifiedFinalizedRootMismatch);
    }

    // Block header slot consistency
    if state.latest_block_header.slot > state.slot {
        return Err(CheckpointSyncError::BlockHeaderSlotExceedsState);
    }

    // If block header matches checkpoint slots, roots must match
    let block_root = state.latest_block_header.hash_tree_root();

    if state.latest_block_header.slot == state.latest_finalized.slot
        && block_root != state.latest_finalized.root
    {
        return Err(CheckpointSyncError::BlockHeaderFinalizedRootMismatch);
    }

    if state.latest_block_header.slot == state.latest_justified.slot
        && block_root != state.latest_justified.root
    {
        return Err(CheckpointSyncError::BlockHeaderJustifiedRootMismatch);
    }

    Ok(())
}

/// Fetch the finalized anchor from a single checkpoint URL, retrying transient
/// races where the peer advances finalization between the state and block
/// fetches.
async fn try_checkpoint_url(
    url: &str,
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(State, SignedBlock), CheckpointSyncError> {
    let mut attempt = 1;
    loop {
        match fetch_finalized_anchor(url, genesis_time, genesis_validators_root).await {
            Ok(pair) => return Ok(pair),
            Err(CheckpointSyncError::AnchorPairingMismatch)
                if attempt < MAX_ANCHOR_FETCH_ATTEMPTS =>
            {
                warn!(
                    %url,
                    attempt,
                    max = MAX_ANCHOR_FETCH_ATTEMPTS,
                    "Anchor state and block disagree (peer likely advanced finalization mid-fetch); retrying"
                );
                tokio::time::sleep(ANCHOR_FETCH_RETRY_DELAY).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Try each checkpoint URL in order, returning the first successful anchor
/// pair. Logs per-peer success/failure. On total failure, returns
/// the last fetch error encountered.
pub async fn fetch_anchor_block_and_state(
    checkpoint_urls: &[String],
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(State, SignedBlock), CheckpointSyncError> {
    try_urls_in_order(
        checkpoint_urls,
        |url, has_more| async move {
            match try_checkpoint_url(&url, genesis_time, genesis_validators_root).await {
                Ok(pair) => {
                    info!(%url, "Checkpoint sync successful with this peer");
                    Ok(pair)
                }
                Err(err) => {
                    if has_more {
                        warn!(%url, %err, "Checkpoint sync failed for this peer; trying next URL");
                    } else {
                        warn!(%url, %err, "Checkpoint sync failed for this peer; no more URLs to try");
                    }
                    Err(err)
                }
            }
        },
        |last_err| match last_err {
            Some(err) => {
                error!(%err, "All checkpoint sync attempts failed");
                err
            }
            None => CheckpointSyncError::NoCheckpointUrls,
        },
    )
    .await
}

/// Fetch the finalized anchor, retrying any failure (e.g. the peer not yet
/// reachable) for up to MAX_CHECKPOINT_ATTEMPTS attempts with a fixed backoff
/// between them before giving up.
pub async fn fetch_anchor_with_retry(
    checkpoint_urls: &[String],
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(State, SignedBlock), CheckpointSyncError> {
    let mut attempt: u32 = 1;
    loop {
        match fetch_anchor_block_and_state(checkpoint_urls, genesis_time, genesis_validators_root)
            .await
        {
            Ok(pair) => return Ok(pair),
            Err(err) if attempt < MAX_CHECKPOINT_ATTEMPTS => {
                warn!(attempt, %err, "Checkpoint sync attempt failed; retrying");
                tokio::time::sleep(CHECKPOINT_RETRY_BACKOFF).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

// ---------------------------------------------------------------------------
// Beacon path: checkpoint sync against a standard Beacon API server.
// ---------------------------------------------------------------------------

/// Fetch the beacon state a node is to start from: the provider's finalized
/// one, or, with a trusted `checkpoint`, the state at the first slot of its
/// epoch, which is the only one the flag takes ([`verify_anchor_is_checkpoint`]).
///
/// By slot because a provider's finalized state is the checkpoint's own for one
/// epoch and never again. A provider that answers that request with an error
/// status (`404` for a state it no longer holds, or whatever one that serves
/// states by checkpoint alone answers) is asked for its finalized state
/// instead, which may still be the checkpoint's. Whichever it serves is held
/// to the same checks by the caller, so where it came from decides nothing.
async fn fetch_beacon_anchor_state(
    client: &Client,
    base_url: &str,
    config: &Config,
    checkpoint: Option<BeaconCheckpoint>,
) -> Result<BeaconState, CheckpointSyncError> {
    // An epoch with no first slot has no state to ask for; the finalized one
    // is then refused as another checkpoint's.
    let first_slot =
        checkpoint.and_then(|trusted| trusted.epoch.checked_mul(preset::slots_per_epoch()));
    if let Some(slot) = first_slot {
        let url = format!("{base_url}{}", beacon_state_path(slot));
        match fetch_beacon_state(client, &url, config).await {
            Err(CheckpointSyncError::Http(err)) if err.is_status() => info!(
                slot,
                %err,
                "The checkpoint provider does not serve the weak subjectivity checkpoint's \
                 state by its slot; asking for its finalized state"
            ),
            answered => return answered,
        }
    }
    let url = format!("{base_url}{BEACON_FINALIZED_STATE_PATH}");
    fetch_beacon_state(client, &url, config).await
}

/// Fetch the beacon state at `url`, decoding it at the fork its own slot
/// names.
///
/// The fork comes from the slot rather than the `Eth-Consensus-Version`
/// header: SSZ carries no type tag, and lighthouse's checkpoint-sync client
/// resolves it the same way. Deriving it removes any dependence on the peer
/// setting a header correctly.
async fn fetch_beacon_state(
    client: &Client,
    url: &str,
    config: &Config,
) -> Result<BeaconState, CheckpointSyncError> {
    fetch_decoded(client, url, MAX_BEACON_STATE_BYTES, |bytes| {
        let slot = BeaconState::slot_from_ssz(bytes)
            .map_err(CheckpointSyncError::BeaconStateSlotDecode)?;
        let fork = decode::fork_at_slot(config, slot);
        BeaconState::from_ssz(fork, bytes)
            .map_err(|source| CheckpointSyncError::BeaconStateDecode { fork, source })
    })
    .await
}

/// Fetch the signed beacon block at `slot`, decoding it at the fork its own
/// slot names.
///
/// Reuses the gossip path's decoder: the problem is identical, and its slot
/// peek already handles the outer container's offset.
async fn fetch_beacon_block(
    client: &Client,
    base_url: &str,
    config: &Config,
    slot: u64,
) -> Result<SignedBeaconBlock, CheckpointSyncError> {
    let url = format!("{base_url}{}", beacon_block_path(slot));
    let response = client
        .get(&url)
        .header("Accept", "application/octet-stream")
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(CheckpointSyncError::AnchorBlockMissing { slot });
    }
    let bytes = read_bounded(response.error_for_status()?, MAX_BLOCK_BYTES).await?;

    decode::decode_block(config, &bytes)
        .map_err(|err| CheckpointSyncError::BeaconBlockDecode { slot, err })
}

/// Verify a downloaded beacon anchor state is structurally sound.
///
/// The beacon counterpart to [`verify_checkpoint_state`], checking the same
/// classes of fault against beacon's own fields: a genesis anchor is never a
/// legitimate checkpoint, checkpoints cannot sit in the future or out of
/// order, and the header cannot lead the state.
///
/// Says nothing about which network the state belongs to, exactly as the lean
/// one does not; [`verify_state_genesis`] answers that and the caller runs
/// both.
fn verify_beacon_checkpoint_state(state: &BeaconState) -> Result<(), CheckpointSyncError> {
    if state.slot() == 0 {
        return Err(CheckpointSyncError::SlotIsZero);
    }

    if state.validator_count() == 0 {
        return Err(CheckpointSyncError::NoValidators);
    }

    let current_epoch = state.slot() / preset::slots_per_epoch();
    if state.finalized_checkpoint().epoch > current_epoch {
        return Err(CheckpointSyncError::FinalizedExceedsStateSlot);
    }

    if state.current_justified_checkpoint().epoch < state.finalized_checkpoint().epoch {
        return Err(CheckpointSyncError::JustifiedPrecedesFinalized);
    }

    if state.latest_block_header().slot > state.slot() {
        return Err(CheckpointSyncError::BlockHeaderSlotExceedsState);
    }

    Ok(())
}

/// What a beacon anchor state is held to for weak subjectivity: the wall
/// clock's slot, read as each checkpoint provider is asked and again as its
/// anchor is accepted ([`fetch_beacon_anchor`]), and the operator's trusted
/// checkpoint (`--weak-subjectivity-checkpoint`), if one was given.
#[derive(Debug, Clone, Copy)]
pub struct WeakSubjectivityCheck {
    pub current_slot: u64,
    pub checkpoint: Option<BeaconCheckpoint>,
}

impl WeakSubjectivityCheck {
    /// [`Self::at`] the time `now` reads, which must not be before the unix
    /// epoch ([`CheckpointSyncError::ClockBeforeUnixEpoch`]).
    pub fn at_time(
        now: std::time::SystemTime,
        genesis_time: u64,
        config: &Config,
        checkpoint: Option<BeaconCheckpoint>,
    ) -> Result<Self, CheckpointSyncError> {
        let now_secs = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| CheckpointSyncError::ClockBeforeUnixEpoch)?
            .as_secs();
        Self::at(now_secs, genesis_time, config, checkpoint)
    }

    /// The check at the wall clock's slot: `now_secs` since the unix epoch, on
    /// a chain whose genesis is at `genesis_time` with
    /// `config.seconds_per_slot` a slot, slot 0 before genesis. A loaded
    /// network refuses a zero slot duration and a built-in one has none, but a
    /// zero here is an error rather than a slot 0 that would let an anchor of
    /// any age through.
    pub fn at(
        now_secs: u64,
        genesis_time: u64,
        config: &Config,
        checkpoint: Option<BeaconCheckpoint>,
    ) -> Result<Self, CheckpointSyncError> {
        let current_slot = now_secs
            .saturating_sub(genesis_time)
            .checked_div(config.seconds_per_slot)
            .ok_or(CheckpointSyncError::WeakSubjectivity(
                WeakSubjectivityError::DivisionByZero("SECONDS_PER_SLOT"),
            ))?;
        Ok(Self {
            current_slot,
            checkpoint,
        })
    }

    /// The epoch the wall clock is in.
    pub fn current_epoch(&self) -> u64 {
        ethlambda_types::beacon::signing::compute_epoch_at_slot(self.current_slot)
    }
}

/// Check a beacon anchor state against weak subjectivity.
///
/// The state must not be ahead of `check.current_slot`, or it is
/// [`CheckpointSyncError::FutureCheckpoint`]. The specification's period check
/// has no such bound (`current_epoch <= ws_state_epoch + ws_period` holds for
/// any later state), since a client it describes was handed its state rather
/// than sent one by a peer.
///
/// With a trusted checkpoint, the state must be that checkpoint's own
/// ([`verify_anchor_is_checkpoint`]), or it is
/// [`CheckpointSyncError::WeakSubjectivityCheckpointMismatch`] (or, after an
/// empty first slot,
/// [`CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot`]). Then the
/// state must still be within its own weak subjectivity period at
/// `check.current_epoch()` (`is_within_weak_subjectivity_period`, against the
/// checkpoint the state names at its own epoch), or it is
/// [`CheckpointSyncError::StaleCheckpoint`].
///
/// Pure, with the clock an argument, so a test can hold a fixed state at any
/// slot.
fn verify_beacon_weak_subjectivity(
    state: &BeaconState,
    config: &Config,
    check: &WeakSubjectivityCheck,
) -> Result<(), CheckpointSyncError> {
    if state.slot() > check.current_slot {
        return Err(CheckpointSyncError::FutureCheckpoint {
            state_slot: state.slot(),
            current_slot: check.current_slot,
        });
    }
    if let Some(trusted) = &check.checkpoint {
        verify_anchor_is_checkpoint(state, trusted)?;
    }

    let current_epoch = check.current_epoch();
    let state_epoch = ethlambda_types::beacon::signing::compute_epoch_at_slot(state.slot());
    let own = BeaconCheckpoint {
        epoch: state_epoch,
        root: checkpoint_block_root(state, state_epoch)?,
    };
    if !is_within_weak_subjectivity_period(current_epoch, state, &own, config)? {
        return Err(CheckpointSyncError::StaleCheckpoint {
            state_epoch,
            ws_period: compute_weak_subjectivity_period(state, config)?,
            current_epoch,
        });
    }
    Ok(())
}

/// Check that a checkpoint sync anchor state is the trusted checkpoint's own,
/// down to every byte: at the checkpoint epoch's first slot, its latest block
/// at that same slot, and the checkpoint's root that block's root with this
/// state's root as its `state_root`.
///
/// That is what makes the root commit to the whole state: inside its block's
/// own slot a state's header carries a zero `state_root` (`process_block_header`),
/// which stands for the state's own root, so the root, over the header with
/// that root filled in, changes with any byte of the state. A header that
/// already carries a state root there is refused, since that root would be
/// the provider's word rather than this state's.
///
/// After an empty first slot the header's `state_root` is the block's own
/// post-state, an earlier state than the one served, so the root says nothing
/// about the state's bytes: that state is refused
/// ([`CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot`]). Nothing is
/// read from the state's `block_roots` either, which the provider supplies
/// along with the state: an earlier checkpoint "confirmed" there is only the
/// provider vouching for itself.
fn verify_anchor_is_checkpoint(
    state: &BeaconState,
    trusted: &BeaconCheckpoint,
) -> Result<(), CheckpointSyncError> {
    let served = state.latest_block_header();
    let first_slot = trusted.epoch.checked_mul(preset::slots_per_epoch());
    if first_slot == Some(state.slot()) && served.slot < state.slot() {
        return Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
            epoch: trusted.epoch,
            boundary_slot: state.slot(),
            block_slot: served.slot,
        });
    }
    let state_root_left_zero = served.state_root == Root::ZERO;
    let mut header = served.clone();
    if state_root_left_zero {
        header.state_root = state.hash_tree_root();
    }
    let anchor_root = header.hash_tree_root();
    if first_slot != Some(state.slot())
        || header.slot != state.slot()
        || !state_root_left_zero
        || anchor_root != trusted.root
    {
        return Err(CheckpointSyncError::WeakSubjectivityCheckpointMismatch {
            expected_epoch: trusted.epoch,
            expected_root: trusted.root,
            anchor_epoch: ethlambda_types::beacon::signing::compute_epoch_at_slot(state.slot()),
            anchor_slot: state.slot(),
            anchor_root,
        });
    }
    Ok(())
}

/// How a start holds the node to its `--weak-subjectivity-checkpoint`,
/// once the anchor it runs from has been checked against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakSubjectivityHold {
    /// The anchor's finalized checkpoint is at or past the checkpoint's epoch
    /// and holds its block there, so finality holds the node to it from now
    /// on.
    Finalized,
    /// The anchor has not finalized the checkpoint's epoch yet, and nothing
    /// it holds contradicts the checkpoint. The store keeps it
    /// (`Store::set_weak_subjectivity_checkpoint`), and fork choice refuses
    /// every block and head off its chain until finality reaches its epoch,
    /// as phase0 `weak-subjectivity.md`'s sync procedure asks of a node that
    /// syncs up to its checkpoint.
    UntilFinalized,
}

/// What a resume found of its `--weak-subjectivity-checkpoint` in its data
/// directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumedWeakSubjectivity {
    pub hold: WeakSubjectivityHold,
    /// The rows an older build's directory lacks, for the caller to write with
    /// the rest of the resume (`Store::commit_resumed_state`).
    pub rows: WeakSubjectivityRows,
}

/// Check `--weak-subjectivity-checkpoint` against a data directory being
/// resumed.
///
/// A directory checkpoint synced from an anchor state advanced past its
/// block through empty slots is refused first
/// ([`CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot`]): no
/// checkpoint root commits to that state, and every state the directory holds
/// derives from it. It must hold a block at the anchor's slot on its finalized
/// block's own chain, and that block must be the one it records as its anchor
/// (`Store::anchor_provenance`). A directory written before that was recorded
/// has it recorded.
///
/// Finalized past the checkpoint's epoch, the directory must hold the
/// checkpoint's block as the last block at or before that epoch's first slot
/// on its finalized block's own chain ([`WeakSubjectivityHold::Finalized`]).
/// Finalized at it, the finalized block must be the checkpoint's, held here
/// at or before that first slot: an anchor taken inside the epoch, after
/// its first slot, is finalized at that epoch without being its checkpoint.
/// Finalized before it, its justified checkpoint and the unrealized justified
/// and finalized ones its next epoch realizes, each at or past the epoch,
/// must hold that block there, and so must its head, once it has reached the
/// epoch's first slot. Once the checkpoint's block is in the directory, every
/// earlier one of those checkpoints, its finalized checkpoint and a head
/// before the first slot must lead to it. The node then runs held to the
/// checkpoint ([`WeakSubjectivityHold::UntilFinalized`]), however far ahead
/// of the head the checkpoint is.
///
/// Wherever finality is, those three fork choice checkpoints, each at or past
/// the finalized epoch, must be on the finalized block's chain: the next
/// epoch's tick would otherwise move the node off the chain judged here.
///
/// Another block where the checkpoint's should be is
/// [`CheckpointSyncError::WeakSubjectivityCheckpointConflict`]. What the
/// directory cannot judge stops the node
/// ([`CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed`]) rather
/// than letting it run unchecked: an epoch whose first slot is past
/// `u64::MAX`, one whose first slot is before its anchor's (whatever blocks
/// an earlier checkpoint sync left below it), a finalized block it does not
/// hold, or a chain that cannot be walked.
///
/// # What is taken on trust
///
/// Nothing the directory says of its own chain. Every resume walks from the
/// finalized block down to the checkpoint and on to the anchor, and each block
/// on the way is hashed: a header stored under another block's root is
/// [`CheckpointSyncError::DbState`] rather than a link of the chain. Nothing
/// an earlier resume found shortens the walk. A step reads and hashes a
/// 112-byte header (`Store::try_beacon_header_verified`), which commits to its
/// parent as the whole block does. A directory an older build wrote has no
/// headers of their own for its blocks: the first walk reads the whole blocks,
/// and returns their headers to be written ([`WeakSubjectivityRows`]).
///
/// The head, `(slot, root)`, and the fork choice's block index (`LiveChain`
/// by root) are the caller's, not read here: a resume judges the directory
/// its head repair would leave (`Store::plan_head_repair`) before writing
/// that repair, so a refused start leaves the directory as it found it. A
/// checkpoint or block row read here that does not read or decode is
/// [`CheckpointSyncError::DbState`].
pub fn verify_resumed_weak_subjectivity(
    store: &ethlambda_storage::Store,
    trusted: &BeaconCheckpoint,
    head: (u64, Root),
    block_index: &std::collections::HashMap<Root, (u64, Root)>,
) -> Result<ResumedWeakSubjectivity, CheckpointSyncError> {
    let directory = ResumedDirectory {
        anchor_slot: store.anchor_slot(),
        anchor_provenance: store.anchor_provenance()?,
        finalized: store.try_beacon_finalized_checkpoint()?,
        fork_choice_checkpoints: [
            store.try_beacon_justified_checkpoint()?,
            store.try_beacon_unrealized_justified_checkpoint()?,
            store.try_beacon_unrealized_finalized_checkpoint()?,
        ],
        head,
    };
    let mut headers = std::collections::HashMap::new();
    let mut judged = judge_resumed_checkpoint(
        trusted,
        &directory,
        |root| verified_entry(store, root, &mut headers),
        block_index,
    )?;
    judged.rows.headers = headers;
    Ok(judged)
}

/// Checks that the head fork choice picks for a resumed directory, the block
/// `head`, is on the finalized block's chain, before the caller records it.
///
/// `block_index`, which fork choice picks it from, is a table of its own, and
/// one well-formed link there that is not the block's puts a branch on the
/// finalized chain that is not on it. So the chain is walked through the
/// blocks' own headers, hashed, and the index must hold each of them as it is.
/// Headers found without a row are added to `rows`, as
/// [`verify_resumed_weak_subjectivity`] returns them. `checkpoint_epoch` is
/// the pinned checkpoint's, for the
/// [`CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed`] a head off
/// that chain is.
pub fn verify_resumed_head(
    store: &ethlambda_storage::Store,
    head: Root,
    checkpoint_epoch: u64,
    block_index: &std::collections::HashMap<Root, (u64, Root)>,
    rows: &mut WeakSubjectivityRows,
) -> Result<(), CheckpointSyncError> {
    let finalized = store.try_beacon_finalized_checkpoint()?;
    let mut chain = ResumedChain {
        checkpoint_epoch,
        block_entry: |root| verified_entry(store, root, &mut rows.headers),
        index: block_index,
    };
    chain.leads_to_finalized(head, "head", &finalized)
}

/// The slot and parent root of the block `root`, from its header, hashed
/// (`Store::try_beacon_header_verified`). One that had no row of its own is
/// kept in `without_row`, which answers when the block is asked for again.
fn verified_entry(
    store: &ethlambda_storage::Store,
    root: Root,
    without_row: &mut std::collections::HashMap<Root, BeaconBlockHeader>,
) -> Result<Option<(u64, Root)>, ethlambda_storage::Error> {
    if let Some(header) = without_row.get(&root) {
        return Ok(Some((header.slot, header.parent_root)));
    }
    let Some(found) = store.try_beacon_header_verified(&root)? else {
        return Ok(None);
    };
    let entry = (found.header.slot, found.header.parent_root);
    if !found.has_row {
        without_row.insert(root, found.header);
    }
    Ok(Some(entry))
}

/// What [`judge_resumed_checkpoint`] reads from a resumed data directory's
/// store besides its blocks.
struct ResumedDirectory {
    /// The slot its chain begins at ([`ethlambda_storage::Store::anchor_slot`]):
    /// zero from genesis, the anchor state's slot from checkpoint sync.
    anchor_slot: u64,
    /// The block its chain begins from, unless it predates the record.
    anchor_provenance: Option<AnchorProvenance>,
    /// Its finalized checkpoint.
    finalized: BeaconCheckpoint,
    /// The checkpoints its fork choice starts from or moves to at its next
    /// epoch: justified, and the unrealized justified and finalized.
    fork_choice_checkpoints: [BeaconCheckpoint; 3],
    /// Its head, `(slot, root)`.
    head: (u64, Root),
}

/// The blocks a resumed directory is judged on, walked parent by parent.
struct ResumedChain<'a, B> {
    /// The checkpoint's epoch, for the error a broken walk ends in.
    checkpoint_epoch: u64,
    /// A block's slot and parent root by its root, from its header or its block
    /// row, which finality prunes neither of, with the block's identity
    /// checked.
    block_entry: B,
    /// The fork choice's block index (`LiveChain`, every unfinalized block of
    /// every branch and the finalized block, by root).
    index: &'a std::collections::HashMap<Root, (u64, Root)>,
}

impl<B> ResumedChain<'_, B>
where
    B: FnMut(Root) -> Result<Option<(u64, Root)>, ethlambda_storage::Error>,
{
    fn unconfirmed(&self, reason: String) -> CheckpointSyncError {
        CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
            checkpoint_epoch: self.checkpoint_epoch,
            reason,
        }
    }

    /// The slot of the block `root`, `what` to the directory, which must hold
    /// it.
    fn slot_of(&mut self, root: Root, what: &str) -> Result<u64, CheckpointSyncError> {
        match (self.block_entry)(root)? {
            Some((slot, _)) => Ok(slot),
            None => Err(self.unconfirmed(format!(
                "this data directory holds no block {root:?}, {what}"
            ))),
        }
    }

    /// The last block at or before `slot` on the chain of `from`, itself
    /// included, walked down its block rows. Each step must go down in slot,
    /// which is also what bounds the walk.
    fn ancestor(&mut self, from: Root, slot: u64) -> Result<(u64, Root), CheckpointSyncError> {
        self.walk(from, slot, false)
    }

    /// Checks that the chain of the block `root`, fork choice's `what`, holds
    /// `finalized`'s block where its epoch starts, walked as
    /// [`Self::indexed_ancestor`] does.
    fn leads_to_finalized(
        &mut self,
        root: Root,
        what: &str,
        finalized: &BeaconCheckpoint,
    ) -> Result<(), CheckpointSyncError> {
        let Some(slot) = finalized.epoch.checked_mul(preset::slots_per_epoch()) else {
            return Err(self.unconfirmed(format!(
                "the finalized epoch {} starts past u64::MAX",
                finalized.epoch
            )));
        };
        let (_, found) = self.indexed_ancestor(root, slot)?;
        if found != finalized.root {
            return Err(self.unconfirmed(format!(
                "fork choice's {what} {root:?} is not on the chain of the finalized block {:?}",
                finalized.root
            )));
        }
        Ok(())
    }

    /// Checks that the checkpoints fork choice starts from, or moves to at its
    /// next epoch, are on `finalized`'s chain ([`Self::leads_to_finalized`]):
    /// one that is not would take the node off it at that epoch's first tick,
    /// with nothing left to refuse it. One behind `finalized` cannot be
    /// realized any more and is not read.
    fn checkpoints_lead_to_finalized(
        &mut self,
        checkpoints: &[BeaconCheckpoint],
        finalized: &BeaconCheckpoint,
    ) -> Result<(), CheckpointSyncError> {
        for checkpoint in checkpoints {
            if checkpoint.epoch >= finalized.epoch {
                self.leads_to_finalized(checkpoint.root, "checkpoint", finalized)?;
            }
        }
        Ok(())
    }

    /// [`Self::ancestor`] among the blocks fork choice holds: each block on
    /// the way must be in the block index too, as the block its row holds.
    fn indexed_ancestor(
        &mut self,
        from: Root,
        slot: u64,
    ) -> Result<(u64, Root), CheckpointSyncError> {
        self.walk(from, slot, true)
    }

    fn walk(
        &mut self,
        from: Root,
        slot: u64,
        indexed: bool,
    ) -> Result<(u64, Root), CheckpointSyncError> {
        let mut root = from;
        let mut above = None;
        loop {
            let entry = (self.block_entry)(root)?;
            if indexed && self.index.get(&root) != entry.as_ref() {
                return Err(self.unconfirmed(format!(
                    "the chain of {from:?} cannot be walked back to slot {slot}: fork choice's \
                     block index does not hold block {root:?} as it is stored"
                )));
            }
            let Some((block_slot, parent_root)) = entry else {
                return Err(self.unconfirmed(format!(
                    "the chain of {from:?} cannot be walked back to slot {slot}: this data \
                     directory holds no block {root:?}"
                )));
            };
            if above.is_some_and(|above| block_slot >= above) {
                return Err(self.unconfirmed(format!(
                    "the chain of {from:?} does not go down in slot at block {root:?} (slot \
                     {block_slot})"
                )));
            }
            if block_slot <= slot {
                return Ok((block_slot, root));
            }
            above = Some(block_slot);
            root = parent_root;
        }
    }
}

/// [`verify_resumed_weak_subjectivity`] over what it reads from the store:
/// `directory`, a block's slot and parent root by its root (`block_entry`,
/// from the block's header or whole row, which finality never prunes, hashed;
/// [`verified_entry`]), and the fork choice's
/// block index (`LiveChain`, every unfinalized block of every branch and the
/// finalized block, by root).
///
/// The finalized chain is walked block by block rather than read
/// from the canonical slot index: the index follows the head, which a stop
/// between a finality write and the next head computation can leave on
/// another branch than the finalized block, and a directory checkpoint
/// synced again after going stale keeps the earlier sync's rows in it, some
/// naming blocks it does not hold.
fn judge_resumed_checkpoint(
    trusted: &BeaconCheckpoint,
    directory: &ResumedDirectory,
    block_entry: impl FnMut(Root) -> Result<Option<(u64, Root)>, ethlambda_storage::Error>,
    index: &std::collections::HashMap<Root, (u64, Root)>,
) -> Result<ResumedWeakSubjectivity, CheckpointSyncError> {
    let conflict = |found: Root| CheckpointSyncError::WeakSubjectivityCheckpointConflict {
        epoch: trusted.epoch,
        expected: trusted.root,
        found,
    };
    let mut chain = ResumedChain {
        checkpoint_epoch: trusted.epoch,
        block_entry,
        index,
    };
    let Some(first_slot) = trusted.epoch.checked_mul(preset::slots_per_epoch()) else {
        return Err(chain.unconfirmed("its first slot is past u64::MAX".to_string()));
    };
    let ResumedDirectory {
        anchor_slot,
        anchor_provenance,
        finalized,
        fork_choice_checkpoints,
        head: (head_slot, head_root),
    } = *directory;
    let mut rows = WeakSubjectivityRows::default();

    // Finalized past the checkpoint's epoch, the checkpoint's block is the
    // last one at or before the epoch's first slot on the finalized chain. The
    // walk to the anchor goes on from there rather than over the same blocks
    // again, unless that slot is before the anchor's, which is refused below.
    let mut cursor = finalized.root;
    let mut at_first_slot = None;
    if finalized.epoch > trusted.epoch && first_slot >= anchor_slot {
        cursor = chain.ancestor(finalized.root, first_slot)?.1;
        at_first_slot = Some(cursor);
    }

    // The directory starts from its anchor state, which the flag can vouch for
    // only when it is its anchor block's own post-state: one advanced through
    // empty slots has its block below its slot. The finalized chain says which
    // block that is; the directory's own record of it must agree. Nothing is
    // below slot 0 for a genesis anchor to have been advanced from, so its
    // chain is not walked there.
    if let Some(anchor) = &anchor_provenance
        && anchor.block_slot > anchor_slot
    {
        return Err(chain.unconfirmed(format!(
            "this data directory records its anchor block {:?} at slot {}, past its anchor state's \
             slot {anchor_slot}",
            anchor.block_root, anchor.block_slot
        )));
    }
    if anchor_slot > 0 {
        let (block_slot, block_root) = chain.ancestor(cursor, anchor_slot)?;
        if block_slot < anchor_slot {
            return Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                epoch: ethlambda_types::beacon::signing::compute_epoch_at_slot(anchor_slot),
                boundary_slot: anchor_slot,
                block_slot,
            });
        }
        let found = AnchorProvenance {
            block_root,
            block_slot,
        };
        match anchor_provenance {
            None => rows.anchor_provenance = Some(found),
            Some(recorded) if recorded == found => {}
            Some(recorded) => {
                return Err(chain.unconfirmed(format!(
                    "this data directory records block {:?} at slot {} as its anchor, where its \
                     finalized chain holds {block_root:?}",
                    recorded.block_root, recorded.block_slot
                )));
            }
        }
    }
    // The anchor was finalized by fiat besides: no state transition this node
    // ran links it to any block below it, so a checkpoint there cannot be
    // confirmed. A directory checkpoint synced again still holds the earlier
    // sync's blocks there, which a walk would otherwise read.
    if first_slot < anchor_slot {
        return Err(chain.unconfirmed(format!(
            "its first slot {first_slot} is before this data directory's anchor slot {anchor_slot}"
        )));
    }

    if finalized.epoch >= trusted.epoch {
        let found = match at_first_slot {
            Some(found) => found,
            None => {
                // Finalized at the checkpoint's epoch: its finalized block must
                // be here, at or before the epoch's first slot, as a
                // checkpoint's block is. An anchor taken inside the epoch, at a
                // later block, is finalized at that epoch too, but its block is
                // not the checkpoint the epoch's first slot names, and its
                // chain below it is not here to tell which one is.
                let block_slot = chain.slot_of(finalized.root, "its finalized checkpoint's")?;
                if block_slot > first_slot {
                    return Err(chain.unconfirmed(format!(
                        "this data directory's finalized block {:?} at epoch {} is at slot \
                         {block_slot}, after the epoch's first slot {first_slot}",
                        finalized.root, finalized.epoch
                    )));
                }
                finalized.root
            }
        };
        if found != trusted.root {
            return Err(conflict(found));
        }
        chain.checkpoints_lead_to_finalized(&fork_choice_checkpoints, &finalized)?;
        return Ok(ResumedWeakSubjectivity {
            hold: WeakSubjectivityHold::Finalized,
            rows,
        });
    }

    let held = ResumedWeakSubjectivity {
        hold: WeakSubjectivityHold::UntilFinalized,
        rows,
    };

    // Not finalized here yet. Fork choice starts from the justified
    // checkpoint, and the next epoch's tick realizes the unrealized ones,
    // pulled up from blocks this directory already imported: one at or past
    // the epoch must be on the checkpoint's chain, or no head the held fork
    // choice could pick would be, and a finalized one would end the hold. A
    // head that has reached the epoch's first slot has already chosen the
    // block there; one behind it is judged below, once the checkpoint's
    // block is known.
    let reached = fork_choice_checkpoints
        .iter()
        .filter(|checkpoint| checkpoint.epoch >= trusted.epoch)
        .map(|checkpoint| checkpoint.root)
        .chain((head_slot >= first_slot).then_some(head_root));
    for root in reached {
        let (_, found) = chain.indexed_ancestor(root, first_slot)?;
        if found != trusted.root {
            return Err(conflict(found));
        }
    }
    chain.checkpoints_lead_to_finalized(&fork_choice_checkpoints, &finalized)?;

    // Once the checkpoint's block is here, every earlier root fork choice
    // starts from, realizes next or holds as its head must lead to it: be
    // that block's ancestor at its own slot, or the block itself. One past
    // it before the epoch's first slot would be that epoch's block in its
    // place (the ancestor there is the block itself, never that root), and
    // one on another branch can never reach it. A checkpoint behind finality
    // cannot be realized any more, and the finalized one stands in for it.
    let Some(&(checkpoint_block_slot, _)) = index.get(&trusted.root) else {
        return Ok(held);
    };
    if checkpoint_block_slot > first_slot {
        return Err(conflict(
            chain.indexed_ancestor(trusted.root, first_slot)?.1,
        ));
    }
    let earlier = std::iter::once(finalized)
        .chain(fork_choice_checkpoints)
        .filter(|checkpoint| {
            checkpoint.epoch < trusted.epoch && checkpoint.epoch >= finalized.epoch
        })
        .map(|checkpoint| checkpoint.root)
        .chain((head_slot < first_slot).then_some(head_root));
    for root in earlier {
        let Some(&(slot, _)) = index.get(&root) else {
            return Err(chain.unconfirmed(format!(
                "fork choice's block {root:?} is not in its block index"
            )));
        };
        let (_, ancestor) = chain.indexed_ancestor(trusted.root, slot)?;
        if ancestor != root {
            return Err(conflict(root));
        }
    }
    Ok(held)
}

/// Check `--weak-subjectivity-checkpoint` against a start anchored at a
/// network's genesis `state`. At epoch 0 the checkpoint must be the genesis
/// block, which genesis finalizes ([`WeakSubjectivityHold::Finalized`]);
/// another root there is
/// [`CheckpointSyncError::WeakSubjectivityCheckpointConflict`]. A later epoch
/// is synced up to, held by fork choice
/// ([`WeakSubjectivityHold::UntilFinalized`]), unless its first slot is past
/// `u64::MAX` ([`CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed`]).
///
/// Whatever the epoch, `state` must be at slot 0 with its latest block header
/// at slot 0 too, or it is
/// [`CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed`]: the store
/// built from a later one would start finalized at that state's epoch, past
/// the checkpoint's, where fork choice no longer holds the chain to it.
pub fn verify_genesis_weak_subjectivity(
    state: &BeaconState,
    trusted: &BeaconCheckpoint,
) -> Result<WeakSubjectivityHold, CheckpointSyncError> {
    let (state_slot, header_slot) = (state.slot(), state.latest_block_header().slot);
    if state_slot != 0 || header_slot != 0 {
        return Err(CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
            checkpoint_epoch: trusted.epoch,
            reason: format!(
                "the network's genesis state is at slot {state_slot} with its latest block \
                 header at slot {header_slot}; a genesis anchor must have both at slot 0"
            ),
        });
    }
    if trusted.epoch != 0 {
        if trusted
            .epoch
            .checked_mul(preset::slots_per_epoch())
            .is_none()
        {
            return Err(CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                checkpoint_epoch: trusted.epoch,
                reason: "its first slot is past u64::MAX".to_string(),
            });
        }
        return Ok(WeakSubjectivityHold::UntilFinalized);
    }
    let genesis_root = checkpoint_block_root(state, 0)?;
    if genesis_root != trusted.root {
        return Err(CheckpointSyncError::WeakSubjectivityCheckpointConflict {
            epoch: 0,
            expected: trusted.root,
            found: genesis_root,
        });
    }
    Ok(WeakSubjectivityHold::Finalized)
}

/// Check that a beacon anchor's state and block belong together.
///
/// Two checks, in order. First, that their forks belong together
/// ([`fork_choice::verify_anchor_forks`]): the same fork, or, when the slots
/// from a fork's activation on were empty, the state on that fork and the block
/// on the older one, each where `config` schedules it. Anything else means the
/// peer served a container shaped for the wrong fork. `get_forkchoice_store`
/// asks the same, so catching it here lets the error name the peer rather than
/// surfacing a spec violation deeper in.
///
/// Second, that `block` is the one `state.latest_block_header` names, checked
/// on the header root rather than on `block.state_root ==
/// hash_tree_root(state)`. `states/finalized` resolves to the state at the
/// finalized epoch's boundary slot, which may have been empty; when it was,
/// the state has advanced one slot past its own `latest_block_header` (the
/// header still names the last block that actually existed, not the empty
/// boundary slot), so the state's own root no longer matches what the header
/// committed to. Which `state_root` the header is checked with depends on
/// where the state's slot sits against the header's:
///
/// - Same slot: the state is the block's own post-state, and the
///   specification leaves `latest_block_header.state_root` zero for the
///   whole slot. The root is always recomputed from the state with that
///   field cleared, never read from it, so a provider-supplied non-zero
///   value cannot vouch for a state whose other fields differ.
/// - State past the header: `process_slot` filled the field in with the
///   block's real post-state root when the slot moved on, so that
///   historical root is the one the header carries and the block commits
///   to. A zero there is a shape the state transition never produces, and
///   is refused as a mismatch.
/// - Header past the state: refused with
///   [`CheckpointSyncError::BlockHeaderSlotExceedsState`], as
///   [`verify_beacon_checkpoint_state`] refuses it.
fn verify_beacon_anchor_pairing(
    state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
) -> Result<(), CheckpointSyncError> {
    fork_choice::verify_anchor_forks(state, block, config).map_err(|_| {
        CheckpointSyncError::AnchorForkMismatch {
            state: state.fork_name(),
            block: block.fork_name(),
        }
    })?;

    let mut header = state.latest_block_header().clone();
    match state.slot().cmp(&header.slot) {
        std::cmp::Ordering::Less => return Err(CheckpointSyncError::BlockHeaderSlotExceedsState),
        std::cmp::Ordering::Equal => {
            let canonical = state.to_canonical();
            header.state_root = canonical.as_ref().unwrap_or(state).hash_tree_root();
        }
        std::cmp::Ordering::Greater => {
            if header.state_root == Root::ZERO {
                return Err(CheckpointSyncError::AnchorPairingMismatch);
            }
        }
    }
    if header.hash_tree_root() != block.message_hash_tree_root() {
        return Err(CheckpointSyncError::AnchorPairingMismatch);
    }

    Ok(())
}

/// Fetch a beacon anchor pair and verify it.
///
/// State first ([`fetch_beacon_anchor_state`]), then the block at
/// `state.latest_block_header.slot`, which is lighthouse's order and the only
/// one available: the block cannot be addressed until the state names its slot.
/// The pairing and fork checks themselves are [`verify_beacon_anchor_pairing`]'s
/// job, kept pure so they are reachable from a test without an HTTP server. The
/// state's balances are checked ([`verify_effective_balances`]) and it is held
/// to weak subjectivity ([`verify_beacon_weak_subjectivity`]) before the block
/// is asked for, so a peer whose state is refused costs no second request.
///
/// The clock `now` is read as the peer is asked, so a clock before the unix
/// epoch ([`CheckpointSyncError::ClockBeforeUnixEpoch`]) costs no request, and
/// again just before the pair is accepted, which is the read the anchor is
/// held to: the two downloads can carry the clock past the state's weak
/// subjectivity period, and a clock set back can leave the state in the future.
pub async fn fetch_beacon_anchor(
    url: &str,
    config: &Config,
    now: &impl Fn() -> std::time::SystemTime,
    weak_subjectivity_checkpoint: Option<BeaconCheckpoint>,
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(BeaconState, SignedBeaconBlock), CheckpointSyncError> {
    let check_now = || {
        WeakSubjectivityCheck::at_time(now(), genesis_time, config, weak_subjectivity_checkpoint)
    };
    let asked = check_now()?;
    let base_url = trim_trailing_slash(url);
    let client = build_client()?;

    let state =
        fetch_beacon_anchor_state(&client, base_url, config, weak_subjectivity_checkpoint).await?;
    verify_beacon_checkpoint_state(&state)?;
    verify_state_genesis(&state, genesis_time, genesis_validators_root)?;
    verify_effective_balances(&state).map_err(CheckpointSyncError::ImpossibleBalances)?;
    verify_beacon_weak_subjectivity(&state, config, &asked)?;

    let block_slot = state.latest_block_header().slot;
    let block = fetch_beacon_block(&client, base_url, config, block_slot).await?;

    verify_beacon_anchor_pairing(&state, &block, config)?;
    verify_beacon_weak_subjectivity(&state, config, &check_now()?)?;

    Ok((state, block))
}

/// Why a peer did not hand over the anchor's envelope.
///
/// `Unknown` is not "the payload is empty": a peer answers 404 both for a
/// payload it never saw and one that was withheld, and a checkpoint source
/// cannot tell the two apart for us either.
#[derive(Debug, thiserror::Error)]
enum EnvelopeFetchError {
    #[error("the peer does not know the anchor's envelope")]
    Unknown,
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("reading the response failed: {0}")]
    Body(#[source] CheckpointSyncError),
    #[error("SSZ deserialization failed: {0:?}")]
    Decode(DecodeError),
    #[error("the envelope is for another block")]
    WrongBlock,
}

/// Fetch the execution payload envelope of the block at `anchor_root` from one
/// peer.
async fn fetch_envelope(
    client: &Client,
    base_url: &str,
    anchor_root: Root,
) -> Result<gloas::SignedExecutionPayloadEnvelope, EnvelopeFetchError> {
    let url = format!("{base_url}{}", beacon_envelope_path(anchor_root));
    let response = client
        .get(&url)
        .header("Accept", "application/octet-stream")
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(EnvelopeFetchError::Unknown);
    }
    let bytes = read_bounded(response.error_for_status()?, MAX_BLOCK_BYTES)
        .await
        .map_err(EnvelopeFetchError::Body)?;
    let envelope = gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes)
        .map_err(EnvelopeFetchError::Decode)?;
    if envelope.message.beacon_block_root != anchor_root {
        return Err(EnvelopeFetchError::WrongBlock);
    }
    Ok(envelope)
}

/// Best-effort fetch of a gloas anchor's execution payload envelope, so the
/// node can serve and build on the anchor's payload without waiting for a FULL
/// child to make the req/resp by-root path fetch it.
///
/// Tries each URL in order and returns the first envelope that names
/// `anchor_root`. Every failure is logged at `info!` and skipped, including a
/// 404: it means the peer does not know the payload, which is not evidence the
/// payload is empty, so the caller must not conclude that. Verification is the
/// chain actor's job; this only transports.
pub async fn fetch_anchor_envelope(
    urls: &[String],
    anchor_root: Root,
) -> Option<gloas::SignedExecutionPayloadEnvelope> {
    let client = build_client()
        .inspect_err(|err| info!(%err, "Skipping the anchor envelope fetch"))
        .ok()?;
    for url in urls {
        let base_url = trim_trailing_slash(url);
        match fetch_envelope(&client, base_url, anchor_root).await {
            Ok(envelope) => {
                info!(%url, "Fetched the anchor's execution payload envelope");
                return Some(envelope);
            }
            Err(err) => info!(%url, %err, "No anchor execution payload envelope from this peer"),
        }
    }
    None
}

/// Try each checkpoint URL in order, then retry the whole list, exactly as
/// the lean path does. The two loops are shared rather than duplicated:
/// `try_urls_in_order` and the fixed backoff mean the same thing on both
/// chains.
pub async fn fetch_beacon_anchor_with_retry(
    checkpoint_urls: &[String],
    config: &Config,
    weak_subjectivity_checkpoint: Option<BeaconCheckpoint>,
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(BeaconState, SignedBeaconBlock), CheckpointSyncError> {
    fetch_beacon_anchor_with_retry_on(
        std::time::SystemTime::now,
        checkpoint_urls,
        config,
        weak_subjectivity_checkpoint,
        genesis_time,
        genesis_validators_root,
    )
    .await
}

/// [`fetch_beacon_anchor_with_retry`] on the clock `now`, which
/// [`fetch_beacon_anchor`] reads afresh as it asks each peer of every attempt
/// and again as it accepts that peer's anchor: an anchor is held to the weak
/// subjectivity period at the epoch it is accepted in, and a clock that reads
/// before the unix epoch ([`CheckpointSyncError::ClockBeforeUnixEpoch`]) fails
/// the peer as a peer's own fault would, and is read again for the next.
async fn fetch_beacon_anchor_with_retry_on(
    now: impl Fn() -> std::time::SystemTime,
    checkpoint_urls: &[String],
    config: &Config,
    weak_subjectivity_checkpoint: Option<BeaconCheckpoint>,
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(BeaconState, SignedBeaconBlock), CheckpointSyncError> {
    let mut attempt: u32 = 1;
    loop {
        let outcome = fetch_beacon_anchor_attempt(
            checkpoint_urls,
            config,
            &now,
            weak_subjectivity_checkpoint,
            genesis_time,
            genesis_validators_root,
        )
        .await;

        match outcome {
            Ok(pair) => return Ok(pair),
            Err(err) if attempt < MAX_CHECKPOINT_ATTEMPTS => {
                warn!(attempt, %err, "Checkpoint sync attempt failed; retrying");
                tokio::time::sleep(CHECKPOINT_RETRY_BACKOFF).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// One attempt of [`fetch_beacon_anchor_with_retry`]: each URL in order,
/// every anchor held to weak subjectivity on the clock `now`, as
/// [`fetch_beacon_anchor`] reads it.
async fn fetch_beacon_anchor_attempt(
    checkpoint_urls: &[String],
    config: &Config,
    now: &impl Fn() -> std::time::SystemTime,
    weak_subjectivity_checkpoint: Option<BeaconCheckpoint>,
    genesis_time: u64,
    genesis_validators_root: Root,
) -> Result<(BeaconState, SignedBeaconBlock), CheckpointSyncError> {
    try_urls_in_order(
        checkpoint_urls,
        |url, has_more| async move {
            let fetched = fetch_beacon_anchor(
                &url,
                config,
                now,
                weak_subjectivity_checkpoint,
                genesis_time,
                genesis_validators_root,
            )
            .await;
            match fetched {
                Ok(pair) => {
                    info!(%url, "Checkpoint sync successful with this peer");
                    Ok(pair)
                }
                Err(err) => {
                    if has_more {
                        warn!(%url, %err, "Checkpoint sync failed for this peer; trying next URL");
                    } else {
                        warn!(%url, %err, "Checkpoint sync failed for this peer; no more URLs to try");
                    }
                    Err(err)
                }
            }
        },
        |last_err| match last_err {
            Some(err) => {
                error!(%err, "All checkpoint sync attempts failed");
                err
            }
            None => CheckpointSyncError::NoCheckpointUrls,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    // The URL helpers first, then the checkpoint-sync path that uses them.

    #[test]
    fn trim_trailing_slash_strips_exactly_one() {
        assert_eq!(trim_trailing_slash("http://peer:5052/"), "http://peer:5052");
        assert_eq!(trim_trailing_slash("http://peer:5052"), "http://peer:5052");
    }

    #[test]
    fn clean_urls_trims_and_drops_empties() {
        let urls = vec![
            " http://a ".to_string(),
            String::new(),
            "   ".to_string(),
            "http://b".to_string(),
        ];
        assert_eq!(clean_urls(urls), vec!["http://a", "http://b"]);
    }

    #[test]
    fn clean_urls_accepts_a_borrowed_slice_too() {
        // `run_node` cleans a borrowed URL list rather than consuming it;
        // this pins that the generic bound covers that.
        let urls = vec![" http://a ".to_string()];
        assert_eq!(clean_urls(&urls), vec!["http://a"]);
    }

    #[tokio::test]
    async fn try_urls_in_order_returns_the_first_success() {
        let urls = vec!["a".to_string(), "b".to_string()];
        let result: Result<&str, &str> = try_urls_in_order(
            &urls,
            |url, _has_more| async move { if url == "a" { Err("nope") } else { Ok("yes") } },
            |_last_err| "exhausted",
        )
        .await;
        assert_eq!(result, Ok("yes"));
    }

    #[tokio::test]
    async fn an_empty_list_is_distinguished_from_an_exhausted_one() {
        let empty: Vec<String> = vec![];
        let empty_result: Result<&str, &str> = try_urls_in_order(
            &empty,
            |_url, _has_more| async { Err("unreachable") },
            |last_err| {
                assert!(last_err.is_none(), "an empty list never attempts anything");
                "no urls configured"
            },
        )
        .await;
        assert_eq!(empty_result, Err("no urls configured"));

        let urls = vec!["a".to_string()];
        let exhausted_result: Result<&str, &str> = try_urls_in_order(
            &urls,
            |_url, _has_more| async { Err("boom") },
            |last_err| {
                assert_eq!(last_err, Some("boom"));
                "exhausted"
            },
        )
        .await;
        assert_eq!(exhausted_result, Err("exhausted"));
    }

    #[tokio::test]
    async fn has_more_is_false_only_on_the_last_url() {
        let urls = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let mut seen = Vec::new();
        let _: Result<(), &str> = try_urls_in_order(
            &urls,
            |url, has_more| {
                seen.push((url, has_more));
                async { Err("keep going") }
            },
            |_| "exhausted",
        )
        .await;
        assert_eq!(
            seen,
            vec![
                ("a".to_string(), true),
                ("b".to_string(), true),
                ("c".to_string(), false),
            ]
        );
    }
    use ethlambda_types::beacon::primitives::Bytes32;
    use ethlambda_types::block::BlockHeader;
    use ethlambda_types::checkpoint::Checkpoint;
    use ethlambda_types::state::{JustificationValidators, JustifiedSlots, StateConfig, Validator};
    use libssz_types::SszList;

    // Helper to create valid test state
    fn create_test_state(slot: u64, validators: Vec<Validator>, genesis_time: u64) -> State {
        State {
            slot,
            validators: SszList::try_from(validators).unwrap(),
            latest_block_header: BlockHeader {
                slot,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body_root: Root::ZERO,
                proposer_index: 0,
            },
            latest_justified: Checkpoint {
                slot: slot.saturating_sub(10),
                root: Root::ZERO,
            },
            latest_finalized: Checkpoint {
                slot: slot.saturating_sub(20),
                root: Root::ZERO,
            },
            config: StateConfig { genesis_time },
            historical_block_hashes: Default::default(),
            justified_slots: JustifiedSlots::new(),
            justifications_roots: Default::default(),
            justifications_validators: JustificationValidators::new(),
        }
    }

    fn create_test_validator() -> Validator {
        Validator {
            attestation_pubkey: [1u8; 32],
            proposal_pubkey: [11u8; 32],
            index: 0,
        }
    }

    #[test]
    fn verify_accepts_valid_state() {
        let validators = vec![create_test_validator()];
        let state = create_test_state(100, validators, 1000);
        assert!(verify_checkpoint_state(&state).is_ok());
    }

    #[test]
    fn verify_rejects_slot_zero() {
        let validators = vec![create_test_validator()];
        let state = create_test_state(0, validators, 1000);
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_rejects_empty_validators() {
        let state = create_test_state(100, vec![], 1000);
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_rejects_finalized_after_state_slot() {
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_finalized.slot = 101; // Finalized after state slot
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_rejects_justified_before_finalized() {
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_finalized.slot = 50;
        state.latest_justified.slot = 40; // Justified before finalized
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_accepts_justified_equals_finalized_with_matching_roots() {
        use ethlambda_types::primitives::H256;
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        let common_root = H256::from([42u8; 32]);
        state.latest_finalized.slot = 50;
        state.latest_finalized.root = common_root;
        state.latest_justified.slot = 50; // Same slot
        state.latest_justified.root = common_root; // Same root
        assert!(verify_checkpoint_state(&state).is_ok());
    }

    #[test]
    fn verify_rejects_justified_equals_finalized_with_different_roots() {
        use ethlambda_types::primitives::H256;
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_finalized.slot = 50;
        state.latest_finalized.root = H256::from([1u8; 32]);
        state.latest_justified.slot = 50; // Same slot
        state.latest_justified.root = H256::from([2u8; 32]); // Different root - conflict!
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_rejects_block_header_slot_exceeds_state() {
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_block_header.slot = 101; // Block header slot exceeds state slot
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_accepts_block_header_matches_finalized_with_correct_root() {
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_block_header.slot = 50;
        let block_root = state.latest_block_header.hash_tree_root();
        state.latest_finalized.slot = 50;
        state.latest_finalized.root = block_root;
        assert!(verify_checkpoint_state(&state).is_ok());
    }

    #[test]
    fn verify_rejects_block_header_matches_finalized_with_wrong_root() {
        use ethlambda_types::primitives::H256;
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_block_header.slot = 50;
        state.latest_finalized.slot = 50;
        state.latest_finalized.root = H256::from([99u8; 32]); // Wrong root
        assert!(verify_checkpoint_state(&state).is_err());
    }

    #[test]
    fn verify_accepts_block_header_matches_justified_with_correct_root() {
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_block_header.slot = 90;
        let block_root = state.latest_block_header.hash_tree_root();
        state.latest_justified.slot = 90;
        state.latest_justified.root = block_root;
        assert!(verify_checkpoint_state(&state).is_ok());
    }

    #[test]
    fn verify_rejects_block_header_matches_justified_with_wrong_root() {
        use ethlambda_types::primitives::H256;
        let validators = vec![create_test_validator()];
        let mut state = create_test_state(100, validators, 1000);
        state.latest_block_header.slot = 90;
        state.latest_justified.slot = 90;
        state.latest_justified.root = H256::from([99u8; 32]); // Wrong root
        assert!(verify_checkpoint_state(&state).is_err());
    }

    // --- normalize_base_url ---

    #[test]
    fn normalize_strips_legacy_state_path() {
        assert_eq!(
            normalize_base_url("http://peer:5052/lean/v0/states/finalized"),
            "http://peer:5052"
        );
    }

    #[test]
    fn normalize_passes_through_base_url() {
        assert_eq!(normalize_base_url("http://peer:5052"), "http://peer:5052");
    }

    #[test]
    fn normalize_strips_trailing_slash() {
        assert_eq!(normalize_base_url("http://peer:5052/"), "http://peer:5052");
    }

    #[test]
    fn normalize_strips_legacy_state_path_with_trailing_slash() {
        // Regression: a trailing slash on the legacy path used to defeat
        // strip_suffix, leaving the path embedded in the "base URL".
        assert_eq!(
            normalize_base_url("http://peer:5052/lean/v0/states/finalized/"),
            "http://peer:5052"
        );
    }

    // --- beacon anchor verification ---

    /// A recent-looking anchor built from the mainnet genesis fixture. A real
    /// mainnet state, and the one the identity check runs against, moved off
    /// slot 0 so it is a legitimate checkpoint.
    fn beacon_anchor_state() -> BeaconState {
        let mut state = crate::beacon::mainnet_genesis_state().expect("the fixture decodes");
        *state.slot_mut() = 288;
        state
    }

    /// Slot 0 is never a legitimate checkpoint anchor, however well-formed the
    /// state is otherwise.
    #[test]
    fn a_beacon_state_at_genesis_is_rejected_as_an_anchor() {
        let state = crate::beacon::mainnet_genesis_state().unwrap();

        assert!(matches!(
            verify_beacon_checkpoint_state(&state),
            Err(CheckpointSyncError::SlotIsZero)
        ));
    }

    #[test]
    fn a_structurally_sound_beacon_anchor_passes() {
        assert!(verify_beacon_checkpoint_state(&beacon_anchor_state()).is_ok());
    }

    /// The weak subjectivity check at the last slot of `current_epoch`, with
    /// `checkpoint` as the trusted one.
    fn at_epoch(current_epoch: u64, checkpoint: Option<BeaconCheckpoint>) -> WeakSubjectivityCheck {
        WeakSubjectivityCheck {
            current_slot: current_epoch
                .saturating_add(1)
                .saturating_mul(preset::slots_per_epoch())
                - 1,
            checkpoint,
        }
    }

    /// The anchor state's epoch: [`beacon_anchor_state`]'s slot 288.
    const ANCHOR_EPOCH: u64 = 9;

    /// An anchor is taken up to and including epoch `ANCHOR_EPOCH + period`,
    /// its own weak subjectivity period, and refused as stale one epoch
    /// later. The clock is an argument, so the fixed fixture state is judged
    /// at any epoch.
    #[test]
    fn a_beacon_anchor_past_its_weak_subjectivity_period_is_stale() {
        let state = beacon_anchor_state();
        let config = Config::mainnet();
        let period = compute_weak_subjectivity_period(&state, &config).expect("a period");
        assert!(period > config.min_validator_withdrawability_delay);
        let last = ANCHOR_EPOCH + period;
        for current in [ANCHOR_EPOCH, last] {
            let verdict =
                verify_beacon_weak_subjectivity(&state, &config, &at_epoch(current, None));
            assert!(verdict.is_ok(), "{current}: {verdict:?}");
        }
        match verify_beacon_weak_subjectivity(&state, &config, &at_epoch(last + 1, None)) {
            Err(CheckpointSyncError::StaleCheckpoint {
                state_epoch,
                ws_period,
                current_epoch,
            }) => assert_eq!(
                (state_epoch, ws_period, current_epoch),
                (ANCHOR_EPOCH, period, last + 1)
            ),
            other => panic!("expected a stale checkpoint, got {other:?}"),
        }
    }

    /// An anchor state ahead of the wall clock is refused, whatever its period
    /// and whether or not it is the trusted checkpoint's own: the clock's slot
    /// is the last one a state can be at, and the specification's period check
    /// takes any later one. Before genesis the clock is at slot 0.
    #[test]
    fn a_beacon_anchor_from_the_future_is_refused() {
        let state = checkpoint_anchor_state();
        let config = Config::mainnet();
        let own = BeaconCheckpoint {
            epoch: ANCHOR_EPOCH,
            root: checkpoint_block_root(&state, ANCHOR_EPOCH).expect("its own root"),
        };
        for checkpoint in [None, Some(own)] {
            let at = |current_slot| WeakSubjectivityCheck {
                current_slot,
                checkpoint,
            };
            for current_slot in [state.slot(), state.slot() + 1] {
                let verdict = verify_beacon_weak_subjectivity(&state, &config, &at(current_slot));
                assert!(
                    verdict.is_ok(),
                    "{checkpoint:?} at {current_slot}: {verdict:?}"
                );
            }
            for current_slot in [state.slot() - 1, 1, 0] {
                assert!(
                    is_within_weak_subjectivity_period(
                        at(current_slot).current_epoch(),
                        &state,
                        &own,
                        &config
                    )
                    .unwrap(),
                    "the period says nothing of the future"
                );
                match verify_beacon_weak_subjectivity(&state, &config, &at(current_slot)) {
                    Err(CheckpointSyncError::FutureCheckpoint {
                        state_slot,
                        current_slot: named,
                    }) => assert_eq!((state_slot, named), (state.slot(), current_slot)),
                    other => panic!("{checkpoint:?} at {current_slot}: {other:?}"),
                }
            }
        }
    }

    /// Mainnet's genesis block root, which [`crate::beacon::mainnet_genesis_state`]
    /// (eth-clients' own file) must name: a value from outside this code, so
    /// a test of the genesis check does not compute its expectation with the
    /// function under test.
    const MAINNET_GENESIS_BLOCK_ROOT: &str =
        "4d611d5b93fdab69013a7f0a2f961caca0c853f87cfe9595fe50038163079360";

    fn mainnet_genesis_block_root() -> Root {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(MAINNET_GENESIS_BLOCK_ROOT, &mut bytes).unwrap();
        Root::from(bytes)
    }

    /// The mismatch a trusted checkpoint other than `anchor` is refused with.
    fn is_mismatch(
        verdict: Result<(), CheckpointSyncError>,
        trusted: BeaconCheckpoint,
        anchor_slot: u64,
        anchor_root: Root,
    ) -> bool {
        match verdict {
            Err(CheckpointSyncError::WeakSubjectivityCheckpointMismatch {
                expected_epoch,
                expected_root,
                anchor_epoch,
                anchor_slot: slot,
                anchor_root: root,
            }) => {
                (expected_epoch, expected_root) == (trusted.epoch, trusted.root)
                    && (anchor_epoch, slot, root)
                        == (
                            anchor_slot / preset::slots_per_epoch(),
                            anchor_slot,
                            anchor_root,
                        )
            }
            _ => false,
        }
    }

    /// [`beacon_anchor_state`] as the state its own block left, inside that
    /// block's slot: the latest block header at the state's slot, with the
    /// zero `state_root` `process_block_header` leaves there. The shape a
    /// weak subjectivity checkpoint's state has when its epoch's first slot
    /// holds a block.
    fn checkpoint_anchor_state() -> BeaconState {
        let mut state = beacon_anchor_state();
        state.latest_block_header_mut().slot = state.slot();
        assert_eq!(state.latest_block_header().state_root, Root::ZERO);
        state
    }

    /// Checkpoint sync takes only the trusted checkpoint's own state: at the
    /// checkpoint epoch's first slot, its latest block the checkpoint's root.
    /// An earlier checkpoint the state's own `block_roots` hold is refused,
    /// since those roots are the provider's word; so is another root, a later
    /// epoch, and a state past the epoch's first slot, all before staleness
    /// is looked at.
    #[test]
    fn a_trusted_checkpoint_must_be_the_anchor_itself() {
        let state = checkpoint_anchor_state();
        let config = Config::mainnet();
        let own = checkpoint_block_root(&state, ANCHOR_EPOCH).expect("its own root");
        let earlier = checkpoint_block_root(&state, ANCHOR_EPOCH - 1).expect("in the window");
        let checkpoint = |epoch, root| BeaconCheckpoint { epoch, root };

        let check = at_epoch(ANCHOR_EPOCH, Some(checkpoint(ANCHOR_EPOCH, own)));
        let verdict = verify_beacon_weak_subjectivity(&state, &config, &check);
        assert!(verdict.is_ok(), "{verdict:?}");

        let wrong = Root::repeat_byte(0x5a);
        let far_future = u64::MAX;
        for (trusted, current) in [
            // On the state's chain by its own block roots, and still refused.
            (checkpoint(ANCHOR_EPOCH - 1, earlier), ANCHOR_EPOCH),
            (checkpoint(ANCHOR_EPOCH, wrong), ANCHOR_EPOCH),
            (checkpoint(ANCHOR_EPOCH, wrong), far_future),
            (checkpoint(ANCHOR_EPOCH + 1, own), ANCHOR_EPOCH),
            (checkpoint(u64::MAX, own), ANCHOR_EPOCH),
        ] {
            let verdict =
                verify_beacon_weak_subjectivity(&state, &config, &at_epoch(current, Some(trusted)));
            assert!(
                is_mismatch(verdict, trusted, 288, own),
                "{trusted:?} at {current}"
            );
        }
    }

    /// The checkpoint's root commits to every byte of the state it is held
    /// to: a changed field, in the state's own fields or in its registry,
    /// moves the root the checkpoint would have to be, so the provider's
    /// state is refused. So is a header that already carries a state root at
    /// its own slot, even the state's real one: the root must come from the
    /// state, not from what the provider wrote into the header.
    #[test]
    fn a_trusted_checkpoint_commits_to_the_whole_state() {
        let state = checkpoint_anchor_state();
        let config = Config::mainnet();
        let own = checkpoint_block_root(&state, ANCHOR_EPOCH).expect("its own root");
        let trusted = BeaconCheckpoint {
            epoch: ANCHOR_EPOCH,
            root: own,
        };
        let check = at_epoch(ANCHOR_EPOCH, Some(trusted));

        let mut later_genesis = state.clone();
        *later_genesis.genesis_time_mut() += 1;
        let mut richer = state.clone();
        *richer.balance_mut(0).expect("validator 0") += 1;
        richer.apply_pending_mutations();
        for tampered in [later_genesis, richer] {
            let tampered_root = checkpoint_block_root(&tampered, ANCHOR_EPOCH).expect("a root");
            assert_ne!(tampered_root, own);
            let verdict = verify_beacon_weak_subjectivity(&tampered, &config, &check);
            assert!(is_mismatch(verdict, trusted, 288, tampered_root));
        }

        let mut prefilled = state.clone();
        let state_root = prefilled.hash_tree_root();
        prefilled.latest_block_header_mut().state_root = state_root;
        assert_eq!(
            prefilled.latest_block_header().hash_tree_root(),
            own,
            "as served, the header hashes to the checkpoint's root"
        );
        let verdict = verify_beacon_weak_subjectivity(&prefilled, &config, &check);
        assert!(is_mismatch(verdict, trusted, 288, own));
    }

    /// After an empty first slot, the state at that slot has been advanced
    /// past its latest block, whose header names that block's own post-state:
    /// the checkpoint's root, that block's, says nothing of the state served,
    /// so a trusted checkpoint refuses it even when the header is the
    /// checkpoint's block. Without one, the operator trusts the provider for
    /// the state, and the same anchor is held to its period alone. One slot
    /// later the state is not at the epoch's first slot at all.
    #[test]
    fn a_skipped_boundary_slot_is_refused_under_a_trusted_checkpoint() {
        let config = Config::mainnet();
        let mut skipped = beacon_anchor_state();
        skipped.latest_block_header_mut().state_root = Root::repeat_byte(7);
        assert!(skipped.latest_block_header().slot < skipped.slot());
        let block_root = skipped.latest_block_header().hash_tree_root();
        let trusted = BeaconCheckpoint {
            epoch: ANCHOR_EPOCH,
            root: block_root,
        };

        match verify_beacon_weak_subjectivity(
            &skipped,
            &config,
            &at_epoch(ANCHOR_EPOCH, Some(trusted)),
        ) {
            Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                epoch,
                boundary_slot,
                block_slot,
            }) => assert_eq!((epoch, boundary_slot, block_slot), (ANCHOR_EPOCH, 288, 0)),
            other => panic!("expected a skipped boundary slot, got {other:?}"),
        }
        let verdict =
            verify_beacon_weak_subjectivity(&skipped, &config, &at_epoch(ANCHOR_EPOCH, None));
        assert!(verdict.is_ok(), "{verdict:?}");

        *skipped.slot_mut() = 289;
        let verdict = verify_beacon_weak_subjectivity(
            &skipped,
            &config,
            &at_epoch(ANCHOR_EPOCH, Some(trusted)),
        );
        assert!(is_mismatch(verdict, trusted, 289, block_root));
    }

    /// The block rows of a data directory, `(root, slot, parent_root)`, read
    /// the way `Store::try_block_entry_verified` reads them: `None` for a root
    /// with no row. Panics past 64 reads, so a walk that never ends fails the test
    /// instead of hanging it.
    fn block_rows(
        rows: &[(Root, u64, Root)],
    ) -> impl FnMut(Root) -> Result<Option<(u64, Root)>, ethlambda_storage::Error> {
        let rows = fork_choice_index(rows);
        let mut reads = 0;
        move |root| {
            reads += 1;
            assert!(reads <= 64, "the walk does not end");
            Ok(rows.get(&root).copied())
        }
    }

    /// A fork choice block index from `(root, slot, parent_root)` rows.
    fn fork_choice_index(
        rows: &[(Root, u64, Root)],
    ) -> std::collections::HashMap<Root, (u64, Root)> {
        rows.iter()
            .map(|&(root, slot, parent_root)| (root, (slot, parent_root)))
            .collect()
    }

    /// [`judge_resumed_checkpoint`]'s hold, for a test of the verdict alone.
    fn judge_hold(
        trusted: &BeaconCheckpoint,
        directory: &ResumedDirectory,
        block_entry: impl FnMut(Root) -> Result<Option<(u64, Root)>, ethlambda_storage::Error>,
        index: &std::collections::HashMap<Root, (u64, Root)>,
    ) -> Result<WeakSubjectivityHold, CheckpointSyncError> {
        judge_resumed_checkpoint(trusted, directory, block_entry, index).map(|judged| judged.hold)
    }

    /// The block a conflict names, or `None` for any other verdict.
    fn conflict_with(verdict: Result<WeakSubjectivityHold, CheckpointSyncError>) -> Option<Root> {
        match verdict {
            Err(CheckpointSyncError::WeakSubjectivityCheckpointConflict { found, .. }) => {
                Some(found)
            }
            _ => None,
        }
    }

    /// Whether `verdict` is the refusal of a checkpoint at `epoch` this
    /// directory cannot judge.
    fn is_unconfirmed(
        verdict: &Result<WeakSubjectivityHold, CheckpointSyncError>,
        epoch: u64,
    ) -> bool {
        matches!(
            verdict,
            Err(CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                checkpoint_epoch,
                ..
            }) if *checkpoint_epoch == epoch
        )
    }

    /// A resumed directory finalized at or past the checkpoint's epoch
    /// confirms it from its finalized block's own chain, walked down its
    /// block rows over skipped slots: the finalized checkpoint at its own
    /// epoch, and otherwise the last block at or before the epoch's first
    /// slot. Never from the head's chain, which a stop between a finality
    /// write and the next head computation can leave on another branch: here
    /// the head's branch holds the checkpoint's block where the finalized one
    /// holds another, and the checkpoint is refused. A chain that cannot be
    /// walked there (a missing block, the anchor's own missing parent, a link
    /// that does not go down in slot) stops the node; a checkpoint past
    /// finality and the head is held to until finality.
    #[test]
    fn a_resumed_directory_confirms_the_checkpoint_on_its_finalized_chain() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        // Checkpoint synced at a, epoch 2's first slot. The finalized chain
        // a -> b (epoch 3's first slot empty) -> c -> d -> f, finalized at
        // epoch 6; the head h on a branch g off c, which holds g where the
        // finalized chain holds d.
        let (a, b, c, d, f, g, h) = (
            root(0xa),
            root(0xb),
            root(0xc),
            root(0xd),
            root(0xf),
            root(0x9),
            root(0x8),
        );
        let rows = [
            (a, 2 * spe, root(0x1)),
            (b, 3 * spe + 2, a),
            (c, 4 * spe, b),
            (d, 5 * spe, c),
            (f, 6 * spe, d),
            (g, 5 * spe, c),
            (h, 6 * spe + 1, g),
        ];
        let finalized = BeaconCheckpoint { epoch: 6, root: f };
        let directory = ResumedDirectory {
            anchor_slot: 2 * spe,
            anchor_provenance: None,
            finalized,
            fork_choice_checkpoints: [finalized; 3],
            head: (6 * spe + 1, h),
        };
        let at = |epoch, root| BeaconCheckpoint { epoch, root };
        let judge_over = |trusted: BeaconCheckpoint, rows: &[(Root, u64, Root)]| {
            judge_hold(
                &trusted,
                &directory,
                block_rows(rows),
                &fork_choice_index(&[(f, 6 * spe, d), (h, 6 * spe + 1, g)]),
            )
        };
        let judge = |trusted| judge_over(trusted, &rows);

        for (epoch, expected) in [(2, a), (3, a), (4, c), (5, d), (6, f)] {
            let verdict = judge(at(epoch, expected));
            assert_eq!(
                verdict.as_ref().ok(),
                Some(&WeakSubjectivityHold::Finalized),
                "epoch {epoch}: {verdict:?}"
            );
            match judge(at(epoch, root(0x99))) {
                Err(CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                    epoch: conflicting,
                    expected: named,
                    found,
                }) => assert_eq!((conflicting, named, found), (epoch, root(0x99), expected)),
                other => panic!("epoch {epoch}: expected a conflict, got {other:?}"),
            }
        }
        assert_eq!(
            conflict_with(judge(at(5, g))),
            Some(d),
            "the head's branch is not the finalized chain"
        );

        // Past finality and the head: synced up to, and held to until then.
        let verdict = judge(at(7, root(0x99)));
        assert_eq!(
            verdict.as_ref().ok(),
            Some(&WeakSubjectivityHold::UntilFinalized),
            "{verdict:?}"
        );

        // Before the anchor block, whose parent this directory never held,
        // and past u64::MAX: unjudged.
        for epoch in [1, u64::MAX] {
            assert!(is_unconfirmed(&judge(at(epoch, a)), epoch), "epoch {epoch}");
        }
        // A block missing on the way, or the finalized block itself.
        for missing in [c, f] {
            let without: Vec<_> = rows
                .iter()
                .copied()
                .filter(|row| row.0 != missing)
                .collect();
            assert!(
                is_unconfirmed(&judge_over(at(4, c), &without), 4),
                "without {missing:?}"
            );
        }
        // A link that does not go down in slot: c names f as its parent.
        let looped: Vec<_> = rows
            .iter()
            .map(|&(root, slot, parent)| (root, slot, if root == c { f } else { parent }))
            .collect();
        assert!(is_unconfirmed(&judge_over(at(3, a), &looped), 3));
    }

    /// A resumed directory finalized before the checkpoint's epoch runs held
    /// to it, unless what it already holds there says otherwise: a head that
    /// has passed the epoch's first slot with another block there, or a
    /// checkpoint fork choice starts from (justified) or realizes at its next
    /// epoch (unrealized justified and finalized), at or past the epoch,
    /// whose own chain holds another block there, even when the head's chain
    /// holds the checkpoint's.
    #[test]
    fn a_resumed_directory_holds_an_unfinalized_checkpoint_it_does_not_contradict() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        // Checkpoint synced and finalized at r1, epoch 1; the head's chain r1
        // -> r2 (the checkpoint's block at epoch 2's first slot) -> r3 -> r4,
        // and a fork f2 -> f3 off r1 that skips epoch 2's first slot.
        let (r1, r2, r3, r4, f2, f3) = (
            root(0x1),
            root(0x2),
            root(0x3),
            root(0x4),
            root(0xf2),
            root(0xf3),
        );
        let fork_choice_rows = [
            (r1, spe, Root::ZERO),
            (r2, 2 * spe, r1),
            (r3, 2 * spe + 3, r2),
            (r4, 3 * spe + 1, r3),
            (f2, 2 * spe + 1, r1),
            (f3, 3 * spe, f2),
        ];
        let finalized = BeaconCheckpoint { epoch: 1, root: r1 };
        let judge = |trusted: BeaconCheckpoint, fork_choice: &[BeaconCheckpoint; 3]| {
            let directory = ResumedDirectory {
                anchor_slot: spe,
                anchor_provenance: None,
                finalized,
                fork_choice_checkpoints: *fork_choice,
                head: (3 * spe + 1, r4),
            };
            judge_hold(
                &trusted,
                &directory,
                block_rows(&fork_choice_rows),
                &fork_choice_index(&fork_choice_rows),
            )
        };
        let at = |epoch, root| BeaconCheckpoint { epoch, root };

        // The head's chain, past the epoch's first slot.
        let unjustified = [finalized, finalized, finalized];
        for (trusted, fork_choice) in [
            (at(2, r2), unjustified),
            (at(3, r3), unjustified),
            (at(2, r2), [at(3, r4), at(3, r4), finalized]),
            (at(2, r2), [finalized, at(3, r4), at(3, r4)]),
            (at(4, root(0x99)), unjustified),
        ] {
            let verdict = judge(trusted, &fork_choice);
            assert_eq!(
                verdict.as_ref().ok(),
                Some(&WeakSubjectivityHold::UntilFinalized),
                "{trusted:?} under {fork_choice:?}: {verdict:?}"
            );
        }
        assert_eq!(
            conflict_with(judge(at(2, root(0x99)), &unjustified)),
            Some(r2)
        );
        assert_eq!(conflict_with(judge(at(3, r2), &unjustified)), Some(r3));
        // Justified, or about to be (unrealized justified or finalized), on
        // the fork, whose block at epoch 2 is r1.
        for fork_choice in [
            [at(3, f3), finalized, finalized],
            [finalized, at(3, f3), finalized],
            [finalized, finalized, at(3, f3)],
        ] {
            assert_eq!(
                conflict_with(judge(at(2, r2), &fork_choice)),
                Some(r1),
                "{fork_choice:?}"
            );
        }
        // A checkpoint root the fork choice index does not hold: unjudged.
        assert!(is_unconfirmed(
            &judge(at(2, r2), &[finalized, at(3, root(0x77)), finalized]),
            2
        ));
        assert!(is_unconfirmed(
            &judge(at(u64::MAX, r2), &unjustified),
            u64::MAX
        ));
    }

    /// Once the checkpoint's block is in a resumed directory finalized before
    /// its epoch, everything fork choice starts from, realizes next or holds
    /// as its head before the epoch must lead to it: the finalized and the
    /// justified checkpoints, the unrealized ones, and a head behind the
    /// epoch's first slot. One on another branch (a justified checkpoint at
    /// an earlier epoch, which the epoch filter alone never reads), past the
    /// block in the empty slots before that first slot, or a checkpoint's
    /// block past the first slot itself, contradicts it. Before the block
    /// arrives none of that is judged, and a checkpoint behind finality never
    /// is.
    #[test]
    fn a_resumed_directory_must_lead_to_an_indexed_checkpoint() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        // Finalized at r1, epoch 1. The checkpoint's chain r1 -> a2 (epoch
        // 2's first slot) -> w, the checkpoint's block for epoch 3 two slots
        // before its empty first slot -> gap (in that slot range) -> late
        // (after it). A sibling branch b2 -> b3 off r1.
        let (r1, a2, w, gap, late, b2, b3, z) = (
            root(0x1),
            root(0xa2),
            root(0x77),
            root(0x91),
            root(0x92),
            root(0xb2),
            root(0xb3),
            root(0x2a),
        );
        let rows = [
            (r1, spe, Root::ZERO),
            (a2, 2 * spe, r1),
            (w, 3 * spe - 2, a2),
            (gap, 3 * spe - 1, w),
            (late, 3 * spe + 1, w),
            (b2, 2 * spe, r1),
            (b3, 2 * spe + 1, b2),
            (z, spe, Root::ZERO),
        ];
        let finalized = BeaconCheckpoint { epoch: 1, root: r1 };
        let at = |epoch, root| BeaconCheckpoint { epoch, root };
        let judge = |trusted: BeaconCheckpoint,
                     finalized: BeaconCheckpoint,
                     fork_choice: [BeaconCheckpoint; 3],
                     head: (u64, Root)| {
            let directory = ResumedDirectory {
                anchor_slot: spe,
                anchor_provenance: None,
                finalized,
                fork_choice_checkpoints: fork_choice,
                head,
            };
            judge_hold(
                &trusted,
                &directory,
                block_rows(&rows),
                &fork_choice_index(&rows),
            )
        };
        let held = |verdict: Result<WeakSubjectivityHold, CheckpointSyncError>| {
            verdict.ok() == Some(WeakSubjectivityHold::UntilFinalized)
        };
        let unjustified = [finalized; 3];
        let trusted = at(3, w);

        // Everything on the way to w.
        for (fork_choice, head) in [
            (unjustified, (spe, r1)),
            ([at(2, a2), at(2, a2), finalized], (2 * spe, a2)),
            ([at(2, a2), at(2, a2), at(2, a2)], (3 * spe - 2, w)),
        ] {
            assert!(
                held(judge(trusted, finalized, fork_choice, head)),
                "{fork_choice:?}, head {head:?}"
            );
        }
        // Justified, or about to be, on the sibling branch at an earlier
        // epoch than the checkpoint's.
        for fork_choice in [
            [at(2, b2), finalized, finalized],
            [finalized, at(2, b2), finalized],
            [finalized, finalized, at(2, b2)],
        ] {
            assert_eq!(
                conflict_with(judge(trusted, finalized, fork_choice, (spe, r1))),
                Some(b2),
                "{fork_choice:?}"
            );
        }
        // A head behind the first slot on the sibling branch, or past w in
        // the empty slots before it.
        for head in [(2 * spe + 1, b3), (3 * spe - 1, gap)] {
            assert_eq!(
                conflict_with(judge(trusted, finalized, unjustified, head)),
                Some(head.1),
                "head {head:?}"
            );
        }
        // A finalized checkpoint that is not w's ancestor.
        let elsewhere = at(1, z);
        assert_eq!(
            conflict_with(judge(trusted, elsewhere, [elsewhere; 3], (spe, z))),
            Some(z)
        );
        // A checkpoint whose block is past its epoch's first slot: w's chain
        // holds w there.
        assert_eq!(
            conflict_with(judge(at(3, late), finalized, unjustified, (spe, r1))),
            Some(w)
        );
        // An earlier checkpoint the fork choice index does not hold.
        assert!(is_unconfirmed(
            &judge(
                trusted,
                finalized,
                [at(2, root(0x5e)), finalized, finalized],
                (spe, r1)
            ),
            3
        ));
        // Behind finality: never realized again, so never read.
        assert!(held(judge(
            trusted,
            finalized,
            [finalized, at(0, root(0x5e)), finalized],
            (spe, r1)
        )));
        // Before w arrives, the sibling branch is not judged yet.
        assert!(held(judge(
            at(3, root(0x99)),
            finalized,
            [at(2, b2), finalized, finalized],
            (2 * spe + 1, b3)
        )));
    }

    /// A directory checkpoint synced from an anchor state advanced past its
    /// block (its finalized chain goes below the anchor's slot with no block
    /// there) holds states no checkpoint root commits to, so
    /// `--weak-subjectivity-checkpoint` is refused over it whatever the
    /// checkpoint: its own anchor while still finalized there, after finality
    /// has moved past it, or a later epoch. The same directory synced at a
    /// slot that holds its block resumes, and one whose anchor block it does
    /// not hold, or holds past the anchor's slot, stops the node. A genesis
    /// directory has no checkpoint sync anchor to judge.
    #[test]
    fn a_directory_synced_from_a_skipped_boundary_is_refused_under_a_checkpoint() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        // Anchored at epoch 3's first slot, its block k two slots earlier
        // (skipped), at that slot, after it, or not held at all; then l and
        // m, finalized at epoch 5.
        let (k, l, m) = (root(0xc), root(0xd), root(0xe));
        let judge = |trusted: BeaconCheckpoint,
                     anchor_block_slot: Option<u64>,
                     finalized: BeaconCheckpoint| {
            let anchor_block = anchor_block_slot.map(|slot| (k, slot, root(0x1)));
            let rows: Vec<_> = anchor_block
                .into_iter()
                .chain([(l, 4 * spe, k), (m, 5 * spe, l)])
                .collect();
            let directory = ResumedDirectory {
                anchor_slot: 3 * spe,
                anchor_provenance: None,
                finalized,
                fork_choice_checkpoints: [finalized; 3],
                head: (5 * spe, m),
            };
            judge_hold(
                &trusted,
                &directory,
                block_rows(&rows),
                &fork_choice_index(&rows),
            )
        };
        let at = |epoch, root| BeaconCheckpoint { epoch, root };
        let anchored = at(3, k);
        let past = at(5, m);

        for (trusted, finalized) in [
            (anchored, anchored),
            (anchored, past),
            (past, past),
            (at(7, root(0x99)), anchored),
        ] {
            match judge(trusted, Some(3 * spe - 2), finalized) {
                Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                    epoch,
                    boundary_slot,
                    block_slot,
                }) => assert_eq!(
                    (epoch, boundary_slot, block_slot),
                    (3, 3 * spe, 3 * spe - 2)
                ),
                other => panic!("{trusted:?} finalized {finalized:?}: {other:?}"),
            }
        }

        for (trusted, finalized) in [(anchored, anchored), (anchored, past), (past, past)] {
            let verdict = judge(trusted, Some(3 * spe), finalized);
            assert_eq!(
                verdict.as_ref().ok(),
                Some(&WeakSubjectivityHold::Finalized),
                "{trusted:?} finalized {finalized:?}: {verdict:?}"
            );
        }
        for anchor_block_slot in [None, Some(3 * spe + 1)] {
            for finalized in [anchored, past] {
                assert!(
                    is_unconfirmed(&judge(anchored, anchor_block_slot, finalized), 3),
                    "anchor block at {anchor_block_slot:?}, finalized {finalized:?}"
                );
            }
        }

        let genesis = at(0, root(0x6e));
        let from_genesis = ResumedDirectory {
            anchor_slot: 0,
            anchor_provenance: None,
            finalized: genesis,
            fork_choice_checkpoints: [genesis; 3],
            head: (0, genesis.root),
        };
        let verdict = judge_hold(
            &genesis,
            &from_genesis,
            block_rows(&[(genesis.root, 0, Root::ZERO)]),
            &fork_choice_index(&[(genesis.root, 0, Root::ZERO)]),
        );
        assert_eq!(verdict.ok(), Some(WeakSubjectivityHold::Finalized));
    }

    /// A directory checkpoint synced at epoch 2's first slot, whose finalized
    /// chain holds a block at every slot since, `last_epoch`'s first included,
    /// where it is finalized. A block's root is its slot's.
    struct LongChain {
        rows: std::collections::HashMap<Root, (u64, Root)>,
        directory: ResumedDirectory,
        reads: std::cell::Cell<usize>,
    }

    impl LongChain {
        fn root(slot: u64) -> Root {
            let mut root = [0u8; 32];
            root[..8].copy_from_slice(&(slot + 1).to_be_bytes());
            Root::from(root)
        }

        /// The checkpoint at `epoch` on this chain.
        fn at(epoch: u64) -> BeaconCheckpoint {
            BeaconCheckpoint {
                epoch,
                root: Self::root(epoch * preset::slots_per_epoch()),
            }
        }

        fn finalized_at(last_epoch: u64) -> Self {
            let spe = preset::slots_per_epoch();
            let anchor_slot = 2 * spe;
            let finalized = Self::at(last_epoch);
            Self {
                rows: (anchor_slot..=last_epoch * spe)
                    .map(|slot| (Self::root(slot), (slot, Self::root(slot - 1))))
                    .collect(),
                directory: ResumedDirectory {
                    anchor_slot,
                    anchor_provenance: Some(AnchorProvenance {
                        block_root: Self::root(anchor_slot),
                        block_slot: anchor_slot,
                    }),
                    finalized,
                    fork_choice_checkpoints: [finalized; 3],
                    head: (last_epoch * spe, finalized.root),
                },
                reads: Default::default(),
            }
        }

        /// The verdict on `trusted` and how many block rows it read.
        fn judge(
            &self,
            trusted: BeaconCheckpoint,
        ) -> (Result<ResumedWeakSubjectivity, CheckpointSyncError>, usize) {
            self.reads.set(0);
            let block_entry = |root| {
                self.reads.set(self.reads.get() + 1);
                assert!(self.reads.get() <= 100_000, "the walk does not end");
                Ok(self.rows.get(&root).copied())
            };
            let judged =
                judge_resumed_checkpoint(&trusted, &self.directory, block_entry, &self.rows);
            (judged, self.reads.get())
        }
    }

    /// A finalized checkpoint is found by walking the finalized chain down to
    /// it and on to the anchor, once over each block, at every resume: what one
    /// finds shortens nothing for the next, and leaves nothing to take on
    /// trust. So a block gone or out of its place anywhere on the way, above the
    /// checkpoint or below it, stops the second start as it would the first.
    #[test]
    fn every_resume_walks_its_whole_finalized_chain() {
        let spe = preset::slots_per_epoch();
        let trusted = LongChain::at(50);
        let chain = LongChain::finalized_at(103);
        for start in ["first", "second"] {
            let (judged, reads) = chain.judge(trusted);
            let judged = judged.expect("on the finalized chain");
            assert_eq!(judged.hold, WeakSubjectivityHold::Finalized);
            assert_eq!(judged.rows, WeakSubjectivityRows::default(), "{start}");
            let walked = 101 * spe as usize;
            assert!((walked..walked + 8).contains(&reads), "{start}: {reads}");
        }
        let elsewhere = BeaconCheckpoint {
            epoch: 50,
            root: LongChain::root(1),
        };
        assert!(matches!(
            chain.judge(elsewhere).0,
            Err(CheckpointSyncError::WeakSubjectivityCheckpointConflict { .. })
        ));

        for slot in [80 * spe, 50 * spe, 10 * spe, 2 * spe] {
            let mut cut = LongChain::finalized_at(103);
            cut.rows.remove(&LongChain::root(slot));
            let mut moved = LongChain::finalized_at(103);
            let parent = LongChain::root(slot - 1);
            moved.rows.insert(LongChain::root(slot), (slot + 1, parent));
            for (case, chain) in [("cut", cut), ("moved", moved)] {
                let (judged, _) = chain.judge(trusted);
                assert!(
                    is_unconfirmed(&judged.map(|judged| judged.hold), 50),
                    "{case} at slot {slot}"
                );
            }
        }
    }

    /// The block a directory records as its anchor is only what it says: the
    /// finalized chain is walked to the anchor's slot, and must hold that block
    /// there. A chain with no block at that slot is a skipped boundary, refused
    /// whatever the record says. A record of another block, one that is on
    /// another branch at the very slot included, or of the right one at another
    /// slot is a damaged one. A directory with no record gets the block found,
    /// whether or not the checkpoint is final.
    #[test]
    fn a_recorded_anchor_must_be_on_the_finalized_chain() {
        let spe = preset::slots_per_epoch();
        let trusted = LongChain::at(3);
        let recorded = |root, block_slot| {
            Some(AnchorProvenance {
                block_root: root,
                block_slot,
            })
        };
        let root = LongChain::root;
        let anchor = recorded(root(2 * spe), 2 * spe);

        // The anchor state advanced two slots past its block.
        for provenance in [
            None,
            anchor,
            recorded(root(2 * spe - 2), 2 * spe - 2),
            recorded(Root::repeat_byte(0x7), 2 * spe),
        ] {
            let mut skipped = LongChain::finalized_at(10);
            skipped.rows.remove(&root(2 * spe));
            let entry = (2 * spe - 2, Root::ZERO);
            skipped.rows.insert(root(2 * spe - 2), entry);
            let child = (2 * spe + 1, root(2 * spe - 2));
            skipped.rows.insert(root(2 * spe + 1), child);
            skipped.directory.anchor_provenance = provenance;
            match skipped.judge(trusted).0 {
                Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                    epoch,
                    boundary_slot,
                    block_slot,
                }) => assert_eq!(
                    (epoch, boundary_slot, block_slot),
                    (2, 2 * spe, 2 * spe - 2)
                ),
                other => panic!("{provenance:?}: {other:?}"),
            }
        }

        let beside = Root::repeat_byte(0x7);
        for (case, provenance) in [
            ("not here", recorded(root(1), 2 * spe)),
            ("beside the chain", recorded(beside, 2 * spe)),
            ("another slot", recorded(root(2 * spe), 2 * spe - 1)),
            ("past the state", recorded(root(2 * spe + 1), 2 * spe + 1)),
        ] {
            let mut chain = LongChain::finalized_at(10);
            chain.rows.insert(beside, (2 * spe, Root::ZERO));
            chain.directory.anchor_provenance = provenance;
            for asked in [trusted, LongChain::at(12)] {
                let (judged, _) = chain.judge(asked);
                assert!(
                    is_unconfirmed(&judged.map(|judged| judged.hold), asked.epoch),
                    "{case}: {asked:?}"
                );
            }
        }
        // A genesis directory starts at slot 0, and so must its record.
        let genesis = LongChain::at(0);
        let mut from_genesis = LongChain::finalized_at(3);
        from_genesis.rows.insert(genesis.root, (0, Root::ZERO));
        from_genesis.directory.anchor_slot = 0;
        for (block_slot, taken) in [(0, true), (1, false)] {
            from_genesis.directory.anchor_provenance = recorded(genesis.root, block_slot);
            let judged = from_genesis.judge(trusted).0.map(|judged| judged.hold);
            assert_eq!(judged.is_ok(), taken, "recorded at slot {block_slot}");
            assert_eq!(is_unconfirmed(&judged, 3), !taken);
        }

        let mut unrecorded = LongChain::finalized_at(10);
        unrecorded.directory.anchor_provenance = None;
        for (asked, hold) in [
            (trusted, WeakSubjectivityHold::Finalized),
            (LongChain::at(12), WeakSubjectivityHold::UntilFinalized),
        ] {
            let judged = unrecorded.judge(asked).0.expect("walked to its anchor");
            assert_eq!(judged.hold, hold);
            assert_eq!(judged.rows.anchor_provenance, anchor);
        }
    }

    /// Finality past the checkpoint settles where the finalized chain goes, not
    /// where fork choice does next: its justified checkpoint, and the unrealized
    /// ones the next epoch's tick realizes, must be on that chain too, whether
    /// the checkpoint is final or not. One on another branch, one the block
    /// index has lost, and one whose indexed parent is not its own block's each
    /// stop the start. One behind finality can never be realized, and is not
    /// read.
    #[test]
    fn fork_choice_checkpoints_off_the_finalized_chain_are_refused() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        let at = |epoch, root| BeaconCheckpoint { epoch, root };
        // w -> f, finalized at epoch 3 -> j; and s -> u beside f, on w.
        let (w, f, j, s, u) = (root(0x1), root(0x2), root(0x3), root(0x4), root(0x5));
        let rows = [
            (w, 2 * spe, Root::ZERO),
            (f, 3 * spe, w),
            (j, 4 * spe, f),
            (s, 3 * spe, w),
            (u, 4 * spe, s),
        ];
        let finalized = at(3, f);
        let judge = |trusted, checkpoints, index: &std::collections::HashMap<_, _>| {
            let directory = ResumedDirectory {
                anchor_slot: 2 * spe,
                anchor_provenance: None,
                finalized,
                fork_choice_checkpoints: checkpoints,
                head: (4 * spe, j),
            };
            judge_hold(&trusted, &directory, block_rows(&rows), index)
        };
        let whole = fork_choice_index(&rows[1..]);
        let mut lost = whole.clone();
        lost.remove(&j);
        // The index has u on f's chain, where its own block has it on s.
        let mut relinked = whole.clone();
        relinked.insert(u, (4 * spe, f));

        for trusted in [at(2, w), at(3, f), at(5, root(0x99))] {
            for place in 0..3 {
                let with = |checkpoint| {
                    let mut checkpoints = [finalized; 3];
                    checkpoints[place] = checkpoint;
                    checkpoints
                };
                let case = format!("{trusted:?}, checkpoint {place}");
                for held in [at(4, j), at(2, u), at(1, root(0x5e))] {
                    let verdict = judge(trusted, with(held), &whole);
                    assert!(verdict.is_ok(), "{case}: {held:?}: {verdict:?}");
                }
                for (off, index) in [
                    (at(4, u), &whole),
                    (at(3, s), &whole),
                    (at(4, j), &lost),
                    (at(4, u), &relinked),
                ] {
                    let verdict = judge(trusted, with(off), index);
                    assert!(
                        is_unconfirmed(&verdict, trusted.epoch),
                        "{case}: {off:?}: {verdict:?}"
                    );
                }
            }
        }
    }

    /// Fork choice's block index is a table of its own, and says of a block
    /// what its row can contradict: the chain of a checkpoint not final yet is
    /// walked through both, and one the two tell differently is not judged.
    #[test]
    fn an_index_that_disagrees_with_its_blocks_is_unconfirmed() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        let finalized = BeaconCheckpoint {
            epoch: 1,
            root: root(0x1),
        };
        // r1 -> w, the checkpoint's block at epoch 2's first slot -> h.
        let rows = [
            (root(0x1), spe, Root::ZERO),
            (root(0x2), 2 * spe, root(0x1)),
            (root(0x3), 2 * spe + 1, root(0x2)),
            (root(0x4), 2 * spe, root(0x1)),
        ];
        let directory = ResumedDirectory {
            anchor_slot: 0,
            anchor_provenance: None,
            finalized,
            fork_choice_checkpoints: [finalized; 3],
            head: (2 * spe + 1, root(0x3)),
        };
        let trusted = BeaconCheckpoint {
            epoch: 2,
            root: root(0x2),
        };
        let mut index = fork_choice_index(&rows);
        let verdict = judge_hold(&trusted, &directory, block_rows(&rows), &index);
        assert_eq!(verdict.ok(), Some(WeakSubjectivityHold::UntilFinalized));
        // The index has the head on another block than its own row does.
        index.insert(root(0x3), (2 * spe + 1, root(0x4)));
        let verdict = judge_hold(&trusted, &directory, block_rows(&rows), &index);
        assert!(is_unconfirmed(&verdict, 2), "{verdict:?}");
    }

    /// [`verify_resumed_weak_subjectivity`] on `store` as it is: its recorded
    /// head and its whole block index.
    fn verify_as_recorded(
        store: &ethlambda_storage::Store,
        trusted: &BeaconCheckpoint,
    ) -> Result<WeakSubjectivityHold, CheckpointSyncError> {
        let head = store
            .beacon_head()
            .expect("the recorded head names a block");
        verify_resumed_weak_subjectivity(store, trusted, head, &store.try_block_index()?)
            .map(|judged| judged.hold)
    }

    /// Drops the files of `dir` from the page cache, so that the next read of
    /// them goes to the disk. GNU `dd` alone does it, so this is for Linux; a
    /// directory on a `tmpfs` has no disk behind it either way.
    fn forget_cached_files(dir: &std::path::Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            // Pages not on disk yet cannot be dropped.
            std::fs::File::open(&path).unwrap().sync_all().unwrap();
            let dropped = std::process::Command::new("dd")
                .arg(format!("if={}", path.display()))
                .args(["iflag=nocache", "count=0", "status=none"])
                .status();
            assert!(dropped.is_ok_and(|status| status.success()));
        }
    }

    /// How long the judgement of a pinned directory takes on chains of
    /// mainnet-sized blocks and of small ones, over RocksDB opened afresh, with
    /// its files in the page cache and not: by the blocks' 112-byte headers, and,
    /// for a directory an older build wrote, by the whole blocks, the first time
    /// alone. `TMPDIR` says which disk. Run by hand:
    ///
    /// ```text
    /// cargo test --release -p ethlambda --bins -- --ignored --nocapture measure_a_pinned_restart
    /// ```
    #[test]
    #[ignore = "a measurement over up to 100,000 blocks on disk"]
    fn measure_a_pinned_restart_over_a_long_chain() {
        use ethlambda_storage::backend::RocksDBBackend;
        use ethlambda_storage::{ForkCheckpoints, StorageBackend, Store, Table};
        use ethlambda_types::beacon::containers::electra;

        let spe = preset::slots_per_epoch();
        // 32,768 blocks of 128 KiB would be 4 GiB on disk, and the header walk
        // never reads them: the longer chains are of small blocks.
        for (blocks, block_bytes) in [(4_096u64, 128 * 1024), (32_768, 1_024), (100_000, 1_024)] {
            let dir = tempfile::tempdir().unwrap();
            let open = || -> std::sync::Arc<dyn StorageBackend> {
                std::sync::Arc::new(RocksDBBackend::open(dir.path()).unwrap())
            };
            // Bytes no compression shortens, from a xorshift generator.
            let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
            let mut block_at = |slot: u64, parent_root: Root| {
                let mut transaction = Vec::with_capacity(block_bytes);
                while transaction.len() < block_bytes {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    transaction.extend_from_slice(&seed.to_le_bytes());
                }
                let mut body = electra::BeaconBlockBody::empty();
                body.execution_payload.transactions =
                    vec![transaction.try_into().unwrap()].try_into().unwrap();
                SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                    message: electra::BeaconBlock {
                        slot,
                        proposer_index: 0,
                        parent_root,
                        state_root: Root::ZERO,
                        body,
                    },
                    signature: Default::default(),
                })
            };

            let anchor = block_at(0, Root::ZERO);
            let anchor_root = anchor.message_hash_tree_root();
            let trusted = BeaconCheckpoint {
                epoch: 0,
                root: anchor_root,
            };
            let stored = Store::beacon_checkpoint_as_stored;
            let config = Config::mainnet();
            let mut store = Store::init_beacon(open(), 0, config, anchor_root, stored(trusted), 0);
            store.insert_signed_block(anchor_root, anchor).unwrap();
            let mut last = anchor_root;
            for slot in 1..=blocks {
                let block = block_at(slot, last);
                last = block.message_hash_tree_root();
                store.insert_signed_block(last, block).unwrap();
            }
            // The head's state, whole, so that a resume leaves the head alone.
            let mut state = beacon_anchor_state();
            *state.slot_mut() = blocks;
            state.latest_block_header_mut().slot = blocks;
            store.insert_state(last, state).unwrap();
            let finalized = stored(BeaconCheckpoint {
                epoch: blocks / spe,
                root: last,
            });
            store
                .update_checkpoints(ForkCheckpoints::new(last, Some(finalized), Some(finalized)))
                .unwrap();
            drop(store);

            // This open stores as tables what the last one left in its log, so
            // that the ones timed below read those rather than replay it.
            drop(open());

            let judge = |case: &str| {
                if case.contains("cold files") {
                    forget_cached_files(dir.path());
                }
                let store = Store::from_db_state(open()).unwrap().unwrap();
                let index = store.try_block_index().unwrap();
                let started = std::time::Instant::now();
                let judged =
                    verify_resumed_weak_subjectivity(&store, &trusted, (blocks, last), &index)
                        .unwrap();
                let elapsed = started.elapsed().as_secs_f64() * 1_000.0;
                println!("{case}, {blocks} blocks of {block_bytes} bytes: {elapsed:.2} ms");
                assert_eq!(judged.hold, WeakSubjectivityHold::Finalized);
                (store, judged.rows)
            };
            for case in ["pinned restart, cold files", "pinned restart, cached files"] {
                let (_, rows) = judge(case);
                assert_eq!(rows, WeakSubjectivityRows::default());
            }
            // An older build's directory has none of the header rows.
            let backend = open();
            let mut batch = backend.begin_write().unwrap();
            batch
                .delete_range(Table::BeaconBlockHeaders, &[0; 32], &[0xff; 33])
                .unwrap();
            batch.commit().unwrap();
            drop(backend);
            let (mut store, rows) = judge("older directory, first pinned restart");
            assert_eq!(rows.headers.len() as u64, blocks + 1);
            let plan = store.plan_head_repair().unwrap();
            store
                .commit_resumed_state(Default::default(), None, plan, last, rows)
                .unwrap();
            drop(store);
            let (_, rows) = judge("older directory, next pinned restart");
            assert_eq!(rows, WeakSubjectivityRows::default());
        }
    }

    /// The same refusal through a real store: one checkpoint synced from an
    /// anchor state advanced through an empty epoch's first slot past its
    /// block is refused after a reopen, its anchor's own checkpoint
    /// included; one synced at the slot of its block resumes finalized
    /// there.
    #[test]
    fn a_reopened_skipped_boundary_directory_is_refused_under_a_checkpoint() {
        use ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store;
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Store};

        let config = Config::mainnet();
        let reopened = |state: BeaconState, block: SignedBeaconBlock| {
            let backend: std::sync::Arc<dyn StorageBackend> =
                std::sync::Arc::new(InMemoryBackend::new());
            drop(get_forkchoice_store(backend.clone(), state, block, &config).expect("an anchor"));
            Store::from_db_state(backend)
                .expect("this version")
                .expect("a beacon directory")
        };

        let (state, block) = beacon_anchor_pair();
        let root = block.message_hash_tree_root();
        let exact = reopened(state.clone(), block.clone());
        let verdict = verify_as_recorded(
            &exact,
            &BeaconCheckpoint {
                epoch: ANCHOR_EPOCH,
                root,
            },
        );
        assert_eq!(verdict.ok(), Some(WeakSubjectivityHold::Finalized));

        // Advanced through the rest of its epoch to the next one's empty
        // first slot.
        let mut advanced = state;
        advance_one_empty_slot(&mut advanced);
        let boundary_slot = (ANCHOR_EPOCH + 1) * preset::slots_per_epoch();
        *advanced.slot_mut() = boundary_slot;
        let skipped = reopened(advanced, block);
        assert_eq!(skipped.anchor_slot(), boundary_slot);
        for trusted in [
            BeaconCheckpoint {
                epoch: ANCHOR_EPOCH + 1,
                root,
            },
            BeaconCheckpoint {
                epoch: ANCHOR_EPOCH + 4,
                root: Root::repeat_byte(0x99),
            },
        ] {
            match verify_as_recorded(&skipped, &trusted) {
                Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                    epoch,
                    boundary_slot: slot,
                    block_slot,
                }) => assert_eq!(
                    (epoch, slot, block_slot),
                    (ANCHOR_EPOCH + 1, boundary_slot, 288)
                ),
                other => panic!("{trusted:?}: {other:?}"),
            }
        }
    }

    /// Checkpoint syncs `backend` from `state` and `block`, as a start does,
    /// over whatever an earlier sync left in it.
    fn checkpoint_sync_into(
        backend: &std::sync::Arc<dyn ethlambda_storage::StorageBackend>,
        (state, block): (BeaconState, SignedBeaconBlock),
    ) {
        use ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store;
        drop(
            get_forkchoice_store(backend.clone(), state, block, &Config::mainnet())
                .expect("an anchor"),
        );
    }

    /// `backend`'s store, as a restart opens it.
    fn reopen(
        backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend>,
    ) -> ethlambda_storage::Store {
        ethlambda_storage::Store::from_db_state(backend)
            .expect("this version")
            .expect("a beacon directory")
    }

    /// A data directory checkpoint synced again after going stale keeps the
    /// earlier sync's canonical index rows, here one below the new anchor's
    /// slot. The new anchor is what is judged, from the finalized block down:
    /// one whose block is at the anchor's slot resumes under its own
    /// checkpoint, and one advanced past its block is refused naming that
    /// block's slot, not the earlier sync's.
    #[test]
    fn a_directory_synced_again_is_judged_on_its_latest_anchor() {
        use ethlambda_storage::backend::InMemoryBackend;

        let later_epoch = ANCHOR_EPOCH + 3;
        let later_slot = later_epoch * preset::slots_per_epoch();
        let synced_twice = |second: (BeaconState, SignedBeaconBlock)| {
            let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
                std::sync::Arc::new(InMemoryBackend::new());
            checkpoint_sync_into(&backend, beacon_anchor_pair());
            checkpoint_sync_into(&backend, second);
            let store = reopen(backend);
            assert_eq!(store.anchor_slot(), later_slot);
            assert_eq!(
                store.earliest_canonical_block_slot().expect("index reads"),
                Some(288),
                "the earlier sync's row stays below the anchor"
            );
            store
        };

        let (state, block) = beacon_anchor_pair_at(later_slot);
        let root = block.message_hash_tree_root();
        let exact = synced_twice((state, block));
        let verdict = verify_as_recorded(
            &exact,
            &BeaconCheckpoint {
                epoch: later_epoch,
                root,
            },
        );
        assert_eq!(
            verdict.as_ref().ok(),
            Some(&WeakSubjectivityHold::Finalized),
            "{verdict:?}"
        );

        let (mut state, block) = beacon_anchor_pair_at(later_slot - 2);
        advance_one_empty_slot(&mut state);
        *state.slot_mut() = later_slot;
        let root = block.message_hash_tree_root();
        let skipped = synced_twice((state, block));
        match verify_as_recorded(
            &skipped,
            &BeaconCheckpoint {
                epoch: later_epoch,
                root,
            },
        ) {
            Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                epoch,
                boundary_slot,
                block_slot,
            }) => assert_eq!(
                (epoch, boundary_slot, block_slot),
                (later_epoch, later_slot, later_slot - 2)
            ),
            other => panic!("{other:?}"),
        }
    }

    /// A data directory checkpoint synced again keeps the earlier sync's
    /// block rows, and here the later anchor's block is a child of the
    /// earlier anchor's, so its finalized chain walks on below the anchor's
    /// slot into them. The later anchor was finalized by fiat, with no state
    /// transition from those blocks to it ever run here: a checkpoint before
    /// its slot is unconfirmed, at the earlier anchor's own epoch or at a
    /// later one whose first slot is empty on that chain. The later anchor's
    /// own checkpoint still resumes finalized.
    #[test]
    fn a_checkpoint_before_a_second_anchor_is_unconfirmed() {
        use ethlambda_storage::backend::InMemoryBackend;

        let later_epoch = ANCHOR_EPOCH + 3;
        let later_slot = later_epoch * preset::slots_per_epoch();
        let earlier = beacon_anchor_pair();
        let earlier_root = earlier.1.message_hash_tree_root();
        let (mut state, mut block) = beacon_anchor_pair_at(later_slot);
        state.latest_block_header_mut().parent_root = earlier_root;
        let SignedBeaconBlock::Phase0(inner) = &mut block else {
            unreachable!("phase0_block builds a phase0 signed block");
        };
        inner.message.parent_root = earlier_root;
        inner.message.state_root = state.hash_tree_root();
        let later_root = block.message_hash_tree_root();

        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(InMemoryBackend::new());
        checkpoint_sync_into(&backend, earlier);
        checkpoint_sync_into(&backend, (state, block));
        let store = reopen(backend);
        assert_eq!(store.anchor_slot(), later_slot);
        assert_eq!(
            store.try_block_entry(&later_root).expect("reads"),
            Some((later_slot, earlier_root))
        );
        assert_eq!(
            store
                .try_block_entry(&earlier_root)
                .expect("reads")
                .map(|(slot, _)| slot),
            Some(288)
        );

        let verdict = verify_as_recorded(
            &store,
            &BeaconCheckpoint {
                epoch: later_epoch,
                root: later_root,
            },
        );
        assert_eq!(
            verdict.as_ref().ok(),
            Some(&WeakSubjectivityHold::Finalized),
            "{verdict:?}"
        );

        for epoch in [ANCHOR_EPOCH, later_epoch - 1] {
            let trusted = BeaconCheckpoint {
                epoch,
                root: earlier_root,
            };
            let verdict = verify_as_recorded(&store, &trusted);
            assert!(is_unconfirmed(&verdict, epoch), "{trusted:?}: {verdict:?}");
        }
    }

    /// A canonical index row at the anchor's slot says nothing about the
    /// directory's own chain: here a directory synced from a state advanced
    /// past its block, whose row at that block's slot is gone and one at the
    /// anchor's slot names a block the directory does not hold. Its
    /// finalized chain still goes below the anchor's slot with no block
    /// there, so its own checkpoint is refused.
    #[test]
    fn a_dangling_canonical_row_at_the_anchor_slot_is_not_its_block() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Table};

        let backend: std::sync::Arc<dyn StorageBackend> =
            std::sync::Arc::new(InMemoryBackend::new());
        let (mut state, block) = beacon_anchor_pair();
        let root = block.message_hash_tree_root();
        advance_one_empty_slot(&mut state);
        let boundary_slot = (ANCHOR_EPOCH + 1) * preset::slots_per_epoch();
        *state.slot_mut() = boundary_slot;
        checkpoint_sync_into(&backend, (state, block));

        let dangling = Root::repeat_byte(0x42);
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::BlockRoots, vec![288u64.to_be_bytes().to_vec()])
            .expect("delete the anchor block's row");
        let row = vec![(boundary_slot.to_be_bytes().to_vec(), dangling.0.to_vec())];
        batch
            .put_batch(Table::BlockRoots, row)
            .expect("put a row at the anchor's slot");
        batch.commit().expect("commit");

        let store = reopen(backend);
        assert_eq!(
            store.earliest_canonical_block_slot().expect("index reads"),
            Some(boundary_slot)
        );
        assert_eq!(
            store
                .canonical_root_at_slot(boundary_slot)
                .expect("index reads"),
            Some(dangling)
        );
        assert_eq!(store.try_block_entry(&dangling).expect("reads"), None);
        match verify_as_recorded(
            &store,
            &BeaconCheckpoint {
                epoch: ANCHOR_EPOCH + 1,
                root,
            },
        ) {
            Err(CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                epoch,
                boundary_slot: slot,
                block_slot,
            }) => assert_eq!(
                (epoch, slot, block_slot),
                (ANCHOR_EPOCH + 1, boundary_slot, 288)
            ),
            other => panic!("{other:?}"),
        }
    }

    /// Finalized at the checkpoint's own epoch, the finalized block must be
    /// in the directory, at or before the epoch's first slot, before its root
    /// is compared. An anchor taken inside its epoch, at a block past the
    /// first slot (a directory synced without the flag), is finalized at that
    /// epoch under that block's root, but is not the epoch's checkpoint; a
    /// finalized root whose block is not here cannot be judged. A block at
    /// the first slot, or before an empty one, is the checkpoint's.
    #[test]
    fn a_checkpoint_at_the_finalized_epoch_needs_its_block_by_the_first_slot() {
        let spe = preset::slots_per_epoch();
        let root = Root::repeat_byte;
        let k = root(0xc);
        let finalized = BeaconCheckpoint { epoch: 3, root: k };
        let judge = |anchor_slot: u64, rows: &[(Root, u64, Root)]| {
            let directory = ResumedDirectory {
                anchor_slot,
                anchor_provenance: None,
                finalized,
                fork_choice_checkpoints: [finalized; 3],
                head: (3 * spe + 5, k),
            };
            judge_hold(
                &finalized,
                &directory,
                block_rows(rows),
                &fork_choice_index(rows),
            )
        };

        // Checkpoint synced inside epoch 3, at its block five slots past the
        // first; from genesis, finalized at a block past the first slot, or
        // at one this directory does not hold.
        for (anchor_slot, rows) in [
            (3 * spe + 5, vec![(k, 3 * spe + 5, root(0x1))]),
            (0, vec![(k, 3 * spe + 1, root(0x1))]),
            (0, vec![]),
        ] {
            let verdict = judge(anchor_slot, &rows);
            assert!(is_unconfirmed(&verdict, 3), "{rows:?}: {verdict:?}");
        }

        // At the first slot, synced there or from genesis, or before an
        // empty one.
        for (anchor_slot, block_slot) in [(3 * spe, 3 * spe), (0, 3 * spe), (0, 3 * spe - 2)] {
            let verdict = judge(anchor_slot, &[(k, block_slot, root(0x1))]);
            assert_eq!(
                verdict.as_ref().ok(),
                Some(&WeakSubjectivityHold::Finalized),
                "anchor {anchor_slot}, block {block_slot}: {verdict:?}"
            );
        }
    }

    /// The same through a real store: a directory checkpoint synced from a
    /// state two slots into its epoch, at that state's own block, is
    /// finalized at the epoch under the block's root, and that checkpoint is
    /// refused over it.
    #[test]
    fn a_reopened_mid_epoch_anchor_is_not_its_epochs_checkpoint() {
        use ethlambda_storage::backend::InMemoryBackend;

        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(InMemoryBackend::new());
        let (state, block) = beacon_anchor_pair_at(288 + 2);
        let root = block.message_hash_tree_root();
        checkpoint_sync_into(&backend, (state, block));
        let store = reopen(backend);
        let trusted = BeaconCheckpoint {
            epoch: ANCHOR_EPOCH,
            root,
        };
        assert_eq!(store.anchor_slot(), 288 + 2);
        assert_eq!(store.beacon_finalized_checkpoint(), trusted);

        let verdict = verify_as_recorded(&store, &trusted);
        assert!(is_unconfirmed(&verdict, ANCHOR_EPOCH), "{verdict:?}");
    }

    /// A start anchored at genesis confirms the genesis block itself at epoch
    /// 0, mainnet's well-known root against eth-clients' state, and syncs up
    /// to any later checkpoint, held to it, unless its first slot is past
    /// `u64::MAX`.
    #[test]
    fn a_genesis_anchor_confirms_its_block_and_holds_later_checkpoints() {
        let state = crate::beacon::mainnet_genesis_state().expect("the fixture decodes");
        let genesis = mainnet_genesis_block_root();
        let at = |epoch, root| BeaconCheckpoint { epoch, root };

        assert_eq!(
            verify_genesis_weak_subjectivity(&state, &at(0, genesis)).ok(),
            Some(WeakSubjectivityHold::Finalized)
        );
        let wrong = Root::repeat_byte(0x5a);
        match verify_genesis_weak_subjectivity(&state, &at(0, wrong)) {
            Err(CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                epoch,
                expected,
                found,
            }) => assert_eq!((epoch, expected, found), (0, wrong, genesis)),
            other => panic!("expected a conflict, got {other:?}"),
        }
        for epoch in [1, u64::MAX / preset::slots_per_epoch()] {
            assert_eq!(
                verify_genesis_weak_subjectivity(&state, &at(epoch, wrong)).ok(),
                Some(WeakSubjectivityHold::UntilFinalized),
                "epoch {epoch}"
            );
        }
        assert!(matches!(
            verify_genesis_weak_subjectivity(&state, &at(u64::MAX, genesis)),
            Err(CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                checkpoint_epoch: u64::MAX,
                ..
            })
        ));
    }

    /// A genesis anchor must be at slot 0, its latest block header too,
    /// whatever the checkpoint's epoch: a store built from a later state
    /// would start finalized past the checkpoint, where fork choice no longer
    /// holds the chain to it. Each slot is checked on its own.
    #[test]
    fn a_genesis_state_past_slot_zero_is_refused_under_a_checkpoint() {
        let genesis = crate::beacon::mainnet_genesis_state().expect("the fixture decodes");
        let root = mainnet_genesis_block_root();
        let mut later_state = genesis.clone();
        *later_state.slot_mut() = 2 * preset::slots_per_epoch();
        let mut later_header = genesis;
        later_header.latest_block_header_mut().slot = 1;
        for (label, state) in [("state", later_state), ("header", later_header)] {
            for epoch in [0, 1] {
                let trusted = BeaconCheckpoint { epoch, root };
                match verify_genesis_weak_subjectivity(&state, &trusted) {
                    Err(CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                        checkpoint_epoch,
                        reason,
                    }) => {
                        assert_eq!(checkpoint_epoch, epoch, "{label}");
                        assert!(reason.contains("at slot 0"), "{label}: {reason}");
                    }
                    other => panic!("{label} at epoch {epoch}: {other:?}"),
                }
            }
        }
    }

    /// The clock is read as a time, and one before the unix epoch is an error
    /// naming that, never a panic or an epoch 0.
    #[test]
    fn a_clock_before_the_unix_epoch_is_an_error() {
        let config = Config::mainnet();
        let before = std::time::UNIX_EPOCH - Duration::from_secs(1);
        assert!(matches!(
            WeakSubjectivityCheck::at_time(before, 0, &config, None),
            Err(CheckpointSyncError::ClockBeforeUnixEpoch)
        ));
        let genesis = 1_606_824_023;
        let epoch_secs = config.seconds_per_slot * preset::slots_per_epoch();
        let now = std::time::UNIX_EPOCH + Duration::from_secs(genesis + 3 * epoch_secs);
        let check = WeakSubjectivityCheck::at_time(now, genesis, &config, None).expect("a clock");
        assert_eq!(check.current_epoch(), 3);
    }

    /// Every attempt reads the clock afresh as it asks its peer, and a clock
    /// before the unix epoch fails that peer and is read again by the next
    /// attempt, until the attempts run out. The one peer here is a URL that
    /// fails before any connection, so no read is the one an accepted anchor
    /// makes.
    #[tokio::test(start_paused = true)]
    async fn the_clock_is_read_afresh_for_every_attempt() {
        let config = Config::mainnet();
        let urls = ["not a url".to_string()];
        for (clock, expect_clock_error) in [
            (
                std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                false,
            ),
            (std::time::UNIX_EPOCH - Duration::from_secs(1), true),
        ] {
            let reads = std::sync::atomic::AtomicU32::new(0);
            let now = || {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                clock
            };
            let Err(err) =
                fetch_beacon_anchor_with_retry_on(now, &urls, &config, None, 0, Root::ZERO).await
            else {
                panic!("no URL serves an anchor");
            };
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                MAX_CHECKPOINT_ATTEMPTS,
                "one read per attempt"
            );
            if expect_clock_error {
                assert!(
                    matches!(err, CheckpointSyncError::ClockBeforeUnixEpoch),
                    "{err}"
                );
            } else {
                assert!(matches!(err, CheckpointSyncError::Http(_)), "{err}");
            }
        }
    }

    /// The wall clock's slot counts whole slots since genesis, and is 0 before
    /// it; a zero slot duration is an error, not slot 0.
    #[test]
    fn the_check_is_held_at_the_wall_clocks_epoch() {
        let config = Config::mainnet();
        let genesis = 1_606_824_023;
        let epoch_secs = config.seconds_per_slot * preset::slots_per_epoch();
        let spe = preset::slots_per_epoch();
        for (now, slot, epoch) in [
            (genesis - 1, 0, 0),
            (genesis, 0, 0),
            (genesis + epoch_secs - 1, spe - 1, 0),
            (genesis + epoch_secs, spe, 1),
            (genesis + 5 * epoch_secs + 13, 5 * spe + 1, 5),
        ] {
            let check = WeakSubjectivityCheck::at(now, genesis, &config, None).expect("a clock");
            assert_eq!(
                (check.current_slot, check.current_epoch()),
                (slot, epoch),
                "{now}"
            );
            assert_eq!(check.checkpoint, None);
        }
        let trusted = BeaconCheckpoint {
            epoch: 3,
            root: Root::repeat_byte(1),
        };
        let check =
            WeakSubjectivityCheck::at(genesis, genesis, &config, Some(trusted)).expect("a clock");
        assert_eq!(check.checkpoint, Some(trusted));

        let mut stopped = Config::mainnet();
        stopped.seconds_per_slot = 0;
        assert!(matches!(
            WeakSubjectivityCheck::at(genesis + epoch_secs, genesis, &stopped, None),
            Err(CheckpointSyncError::WeakSubjectivity(
                WeakSubjectivityError::DivisionByZero("SECONDS_PER_SLOT")
            ))
        ));
    }

    /// An anchor with an empty validator registry is never legitimate,
    /// however sound its checkpoints and header otherwise are.
    #[test]
    fn a_beacon_anchor_with_no_validators_is_rejected() {
        let mut state = beacon_anchor_state();
        // No element accessor can empty the registry, so this reaches into
        // the fork this fixture actually decodes as (see
        // `beacon_anchor_state`) directly.
        let BeaconState::Phase0(inner) = &mut state else {
            unreachable!("beacon_anchor_state always builds a Phase0 state");
        };
        inner.validators = Default::default();

        assert!(matches!(
            verify_beacon_checkpoint_state(&state),
            Err(CheckpointSyncError::NoValidators)
        ));
    }

    /// The finalized checkpoint can never name an epoch beyond the one the
    /// state's own slot has reached.
    #[test]
    fn a_beacon_anchor_with_finalized_epoch_beyond_state_is_rejected() {
        let mut state = beacon_anchor_state();
        let current_epoch = state.slot() / preset::slots_per_epoch();
        state.finalized_checkpoint_mut().epoch = current_epoch + 1;

        assert!(matches!(
            verify_beacon_checkpoint_state(&state),
            Err(CheckpointSyncError::FinalizedExceedsStateSlot)
        ));
    }

    /// The justified checkpoint can never sit behind the finalized one.
    /// `beacon_anchor_state`'s genesis-derived checkpoints both start at
    /// epoch 0, so moving finalized ahead is the one mutation needed to put
    /// justified behind it.
    #[test]
    fn a_beacon_anchor_with_justified_epoch_before_finalized_is_rejected() {
        let mut state = beacon_anchor_state();
        state.finalized_checkpoint_mut().epoch = 1;

        assert!(matches!(
            verify_beacon_checkpoint_state(&state),
            Err(CheckpointSyncError::JustifiedPrecedesFinalized)
        ));
    }

    /// The header's own slot can never lead the state's slot.
    #[test]
    fn a_beacon_anchor_with_block_header_slot_beyond_state_is_rejected() {
        let mut state = beacon_anchor_state();
        state.latest_block_header_mut().slot = state.slot() + 1;

        assert!(matches!(
            verify_beacon_checkpoint_state(&state),
            Err(CheckpointSyncError::BlockHeaderSlotExceedsState)
        ));
    }

    /// Structurally fine and still not ours: the identity check is what
    /// separates the two.
    #[test]
    fn a_beacon_state_from_another_network_is_rejected() {
        let genesis = crate::beacon::mainnet_genesis().unwrap();
        let state = beacon_anchor_state();

        assert!(verify_beacon_checkpoint_state(&state).is_ok());
        assert!(matches!(
            verify_state_genesis(
                &state,
                genesis.genesis_time + 1,
                genesis.genesis_validators_root
            ),
            Err(GenesisMismatch::GenesisTime { .. })
        ));
    }

    #[test]
    fn a_beacon_state_of_this_network_is_accepted() {
        let genesis = crate::beacon::mainnet_genesis().unwrap();
        let state = beacon_anchor_state();

        assert_eq!(
            verify_state_genesis(
                &state,
                genesis.genesis_time,
                genesis.genesis_validators_root
            ),
            Ok(())
        );
    }

    // --- beacon anchor pairing ---

    use ethlambda_state_transition::beacon::stf;
    use ethlambda_types::beacon::containers::{BeaconBlockHeader, altair, phase0};
    use ethlambda_types::beacon::fork::ForkName;

    /// A phase0 signed block with an empty body, for tests that only care
    /// about `slot`/`parent_root`/`state_root`/`body_root`. Same shape as the
    /// `block` helper in `ethlambda_state_transition`'s own `fork_choice`
    /// test module.
    fn phase0_block(slot: u64, parent_root: Root) -> SignedBeaconBlock {
        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: Root::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        })
    }

    /// An exact anchor pair, built from the mainnet genesis fixture: `state`'s
    /// `latest_block_header` names `block` as a fixed point, the way the
    /// state transition produces one. The header's `state_root` is left
    /// zero, the way it sits inside the block's own slot; the state's root is
    /// then computed against that and written back into the block, so the
    /// header root and the block root agree once that zero is substituted.
    pub(super) fn beacon_anchor_pair() -> (BeaconState, SignedBeaconBlock) {
        beacon_anchor_pair_from(beacon_anchor_state())
    }

    /// [`beacon_anchor_pair`] at `slot` instead of [`beacon_anchor_state`]'s
    /// slot 288.
    pub(super) fn beacon_anchor_pair_at(slot: u64) -> (BeaconState, SignedBeaconBlock) {
        beacon_anchor_pair_of(slot, |_| ())
    }

    /// [`beacon_anchor_pair_at`], with the state changed by `change` before the
    /// block commits to it.
    pub(super) fn beacon_anchor_pair_of(
        slot: u64,
        change: impl FnOnce(&mut BeaconState),
    ) -> (BeaconState, SignedBeaconBlock) {
        let mut state = beacon_anchor_state();
        *state.slot_mut() = slot;
        change(&mut state);
        state.apply_pending_mutations();
        beacon_anchor_pair_from(state)
    }

    /// [`beacon_anchor_pair`] over a caller-built phase0 `state`.
    fn beacon_anchor_pair_from(mut state: BeaconState) -> (BeaconState, SignedBeaconBlock) {
        let parent_root = state.latest_block_header().parent_root;
        let mut signed = phase0_block(state.slot(), parent_root);

        let SignedBeaconBlock::Phase0(inner) = &signed else {
            unreachable!("phase0_block builds a phase0 signed block");
        };
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot: inner.message.slot,
            proposer_index: inner.message.proposer_index,
            parent_root,
            state_root: Root::ZERO,
            body_root: inner.message.body.hash_tree_root(),
        };

        let state_root = state.hash_tree_root();
        let SignedBeaconBlock::Phase0(inner) = &mut signed else {
            unreachable!("phase0_block builds a phase0 signed block");
        };
        inner.message.state_root = state_root;

        (state, signed)
    }

    /// Advance a state one empty slot by hand, the way `process_slot` does:
    /// fill in the header's `state_root`, then move the slot on. The state is
    /// then past its own anchor block, which is the shape a checkpoint-synced
    /// anchor arrives in when the finalized epoch boundary was empty.
    fn advance_one_empty_slot(state: &mut BeaconState) {
        let root = state.hash_tree_root();
        state.latest_block_header_mut().state_root = root;
        *state.slot_mut() += 1;
    }

    #[test]
    fn an_exact_anchor_pair_passes_pairing() {
        let (state, block) = beacon_anchor_pair();
        assert!(verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()).is_ok());
    }

    /// The whole point of the deviation from pairing on `block.state_root ==
    /// hash_tree_root(state)`: a `finalized` state that has advanced past its
    /// own anchor block (the epoch boundary was empty) must still pass.
    #[test]
    fn a_state_advanced_past_its_block_still_passes_pairing() {
        let (mut state, block) = beacon_anchor_pair();
        advance_one_empty_slot(&mut state);

        assert!(verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()).is_ok());
    }

    /// Point `block` at `state_root`, the way a peer serving a forged pair
    /// would make the block commit to whatever state it sends alongside.
    fn commit_block_to(block: &mut SignedBeaconBlock, state_root: Root) {
        let SignedBeaconBlock::Phase0(inner) = block else {
            unreachable!("beacon_anchor_pair builds a phase0 signed block");
        };
        inner.message.state_root = state_root;
    }

    /// A state inside its block's slot may arrive with the header's
    /// `state_root` already filled in with its real root (a node that cached
    /// it). Recomputing the root with that field cleared gives the same
    /// value, so the pair still passes.
    #[test]
    fn a_same_slot_state_with_its_real_root_cached_still_passes_pairing() {
        let (mut state, block) = beacon_anchor_pair();
        state.latest_block_header_mut().state_root = block.state_root();

        assert!(verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()).is_ok());
    }

    /// Inside the block's slot the header's `state_root` must be this
    /// state's own root, so it is recomputed rather than read: a non-zero
    /// value there cannot vouch for a state whose fields were changed.
    #[test]
    fn a_same_slot_state_carrying_the_authentic_root_but_altered_is_rejected() {
        let (mut state, block) = beacon_anchor_pair();
        state.finalized_checkpoint_mut().root = Root::repeat_byte(0xBB);
        state.latest_block_header_mut().state_root = block.state_root();

        assert!(matches!(
            verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()),
            Err(CheckpointSyncError::AnchorPairingMismatch)
        ));
    }

    /// Advancing past the block's slot fills in the header's `state_root`
    /// (`process_slot`), so a state past its block whose header still holds
    /// zero was never produced by the state transition, even when the block
    /// commits to that state's own root, or to the zero the header holds.
    #[test]
    fn a_state_past_its_block_with_an_unfilled_header_root_is_rejected() {
        let (mut state, mut block) = beacon_anchor_pair();
        *state.slot_mut() += 1;

        for committed in [state.hash_tree_root(), Root::ZERO] {
            commit_block_to(&mut block, committed);
            assert!(
                matches!(
                    verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()),
                    Err(CheckpointSyncError::AnchorPairingMismatch)
                ),
                "a block committing to {committed}"
            );
        }
    }

    /// A header can never lead its state, even when the block commits to
    /// that state's root.
    #[test]
    fn a_header_ahead_of_its_state_is_rejected_in_pairing() {
        let (mut state, mut block) = beacon_anchor_pair();
        *state.slot_mut() -= 1;
        commit_block_to(&mut block, state.hash_tree_root());

        assert!(matches!(
            verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()),
            Err(CheckpointSyncError::BlockHeaderSlotExceedsState)
        ));
    }

    /// In its block's own slot the header's `state_root` stands for the state's
    /// root, and is computed, never read: whatever the provider filled in, the
    /// block's own state passes and the store keeps the root computed for it,
    /// and a changed one does not, though its header, filled in with the
    /// block's real state root, is the block's own.
    #[test]
    fn a_state_root_filled_in_by_the_provider_is_computed_again() {
        let (state, block) = beacon_anchor_pair();
        let config = Config::mainnet();
        let state_root = state.hash_tree_root();
        for filled_in in [state_root, Root::repeat_byte(0x5b)] {
            let mut filled = state.clone();
            filled.latest_block_header_mut().state_root = filled_in;
            assert!(verify_beacon_anchor_pairing(&filled, &block, &config).is_ok());
            let store = fork_choice::get_forkchoice_store(
                std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
                filled,
                block.clone(),
                &config,
            )
            .expect("the pair matches");
            let kept = store.get_state(&block.message_hash_tree_root()).unwrap();
            let kept = kept
                .expect("the anchor state")
                .latest_block_header()
                .state_root;
            assert_eq!(kept, state_root, "filled in with {filled_in}");
        }

        let mut changed = state.clone();
        changed.latest_block_header_mut().state_root = state_root;
        *changed.balance_mut(0).unwrap() += 1;
        assert_eq!(
            changed.latest_block_header().hash_tree_root(),
            block.message_hash_tree_root()
        );
        assert!(matches!(
            verify_beacon_anchor_pairing(&changed, &block, &config),
            Err(CheckpointSyncError::AnchorPairingMismatch)
        ));
    }

    #[test]
    fn a_block_the_state_does_not_name_is_rejected() {
        let (state, mut block) = beacon_anchor_pair();
        let SignedBeaconBlock::Phase0(inner) = &mut block else {
            unreachable!("beacon_anchor_pair builds a phase0 signed block");
        };
        // Change the block without updating the header that is supposed to
        // name it: the header still points at the original block.
        inner.message.parent_root = Root::repeat_byte(0xAA);

        assert!(matches!(
            verify_beacon_anchor_pairing(&state, &block, &Config::mainnet()),
            Err(CheckpointSyncError::AnchorPairingMismatch)
        ));
    }

    /// A phase0 block at slot 31 and the state it leaves, moved on by the state
    /// transition into slot 32, the empty first slot of epoch 1, where
    /// `config` activates altair.
    pub(super) fn cross_fork_anchor_pair(config: &Config) -> (BeaconState, SignedBeaconBlock) {
        let boundary = preset::slots_per_epoch();
        let mut state = crate::beacon::mainnet_genesis_state().expect("the fixture decodes");
        *state.slot_mut() = boundary - 1;
        let (mut state, block) = beacon_anchor_pair_from(state);
        stf::process_slots(&mut state, boundary, config)
            .expect("the state advances into the next epoch");
        (state, block)
    }

    /// A finalized state sits at an epoch's first slot, and when that slot is a
    /// fork's activation and was empty, the state is on the new fork and the
    /// block it names is on the old one.
    #[test]
    fn a_state_upgraded_past_its_block_passes_pairing() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Altair, 1);
        let (state, block) = cross_fork_anchor_pair(&config);
        assert_eq!((block.fork_name(), block.slot()), (ForkName::Phase0, 31));
        assert_eq!((state.fork_name(), state.slot()), (ForkName::Altair, 32));

        assert!(verify_beacon_anchor_pairing(&state, &block, &config).is_ok());
    }

    /// The same pair under a schedule that puts either slot on another fork is
    /// one the chain never produced, whatever its header names.
    #[test]
    fn a_cross_fork_pair_the_schedule_does_not_explain_is_rejected() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Altair, 1);
        let (state, block) = cross_fork_anchor_pair(&config);

        for other in [
            config.clone().with_fork_epoch(ForkName::Altair, 0),
            config.clone().with_fork_epoch(ForkName::Altair, 2),
            config.clone().with_fork_epoch(ForkName::Bellatrix, 1),
        ] {
            assert!(matches!(
                verify_beacon_anchor_pairing(&state, &block, &other),
                Err(CheckpointSyncError::AnchorForkMismatch {
                    state: ForkName::Altair,
                    block: ForkName::Phase0,
                })
            ));
        }
    }

    /// A lean state or block is no beacon anchor, and is refused rather than
    /// reaching a beacon accessor, which would panic on it.
    #[test]
    fn a_lean_anchor_is_rejected_in_pairing() {
        let lean = BeaconState::Lean(create_test_state(100, vec![create_test_validator()], 1000));
        let (_, block) = beacon_anchor_pair();

        assert!(matches!(
            verify_beacon_anchor_pairing(&lean, &block, &Config::mainnet()),
            Err(CheckpointSyncError::AnchorForkMismatch {
                state: ForkName::Lean,
                block: ForkName::Phase0,
            })
        ));
    }

    #[test]
    fn a_fork_mismatch_between_state_and_block_is_rejected() {
        let (state, _) = beacon_anchor_pair();
        let altair_block = SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot: state.slot(),
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: altair::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: Default::default(),
                },
            },
            signature: Default::default(),
        });

        assert!(matches!(
            verify_beacon_anchor_pairing(&state, &altair_block, &Config::mainnet()),
            Err(CheckpointSyncError::AnchorForkMismatch {
                state: ForkName::Phase0,
                block: ForkName::Altair,
            })
        ));
    }
}

/// The anchor-envelope fast path, against a one-shot HTTP server.
#[cfg(test)]
mod anchor_envelope_tests {
    use super::*;
    use libssz::SszEncode as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    /// How a peer answers a request.
    enum Answer {
        /// A status and a whole body, with its length declared.
        Whole(&'static str, Vec<u8>),
        /// `200 OK` and a `Content-Length` of so many bytes, none of which
        /// follow.
        Declared(u64),
        /// `200 OK` and so many chunks of 1 MiB each, with no length declared.
        Chunks(usize),
    }

    /// One MiB, the size of an [`Answer::Chunks`] chunk.
    const MIB: usize = 1024 * 1024;

    async fn send(socket: &mut tokio::net::TcpStream, answer: Answer) -> std::io::Result<()> {
        let head = |status: &str, length: String| {
            format!("HTTP/1.1 {status}\r\n{length}\r\nconnection: close\r\n\r\n")
        };
        match answer {
            Answer::Whole(status, body) => {
                let length = format!("content-length: {}", body.len());
                socket.write_all(head(status, length).as_bytes()).await?;
                socket.write_all(&body).await?;
            }
            Answer::Declared(length) => {
                let length = format!("content-length: {length}");
                socket.write_all(head("200 OK", length).as_bytes()).await?;
            }
            Answer::Chunks(count) => {
                let chunked = "transfer-encoding: chunked".to_string();
                socket.write_all(head("200 OK", chunked).as_bytes()).await?;
                let chunk = vec![0u8; MIB];
                for _ in 0..count {
                    socket.write_all(format!("{MIB:x}\r\n").as_bytes()).await?;
                    socket.write_all(&chunk).await?;
                    socket.write_all(b"\r\n").await?;
                }
                socket.write_all(b"0\r\n\r\n").await?;
            }
        }
        socket.shutdown().await
    }

    /// Serves `status` and `body` to every request until dropped, and returns
    /// the base URL. The request line is captured on the channel.
    async fn serve(
        status: &'static str,
        body: Vec<u8>,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        serve_with(move |_| (status, body.clone())).await
    }

    /// [`serve`], with the status and body `respond` answers each request line
    /// with, decided before any byte of the answer is written.
    async fn serve_with(
        respond: impl Fn(&str) -> (&'static str, Vec<u8>) + Send + 'static,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        serve_answers(move |line| {
            let (status, body) = respond(line);
            Answer::Whole(status, body)
        })
        .await
    }

    /// [`serve_with`], with an answer of any shape.
    async fn serve_answers(
        respond: impl Fn(&str) -> Answer + Send + 'static,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let line = request.lines().next().unwrap_or_default().to_owned();
                let answer = respond(&line);
                let _ = tx.send(line);
                // A peer the client hung up on.
                let _ = send(&mut socket, answer).await;
            }
        });
        (url, rx)
    }

    fn envelope_for(root: Root) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 7,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 0,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 3,
                beacon_block_root: root,
                parent_beacon_block_root: Root::ZERO,
            },
            signature: Default::default(),
        }
    }

    #[tokio::test]
    async fn the_envelope_is_fetched_from_the_peers_endpoint() {
        let root = Root::repeat_byte(7);
        let envelope = envelope_for(root);
        let (url, mut requests) = serve("200 OK", envelope.to_ssz()).await;

        let fetched = fetch_anchor_envelope(&[url], root).await;

        assert_eq!(fetched, Some(envelope));
        let line = requests.recv().await.unwrap();
        assert!(
            line.starts_with(&format!(
                "GET /eth/v1/beacon/execution_payload_envelopes/0x{root:x} "
            )),
            "unexpected request: {line}"
        );
    }

    #[tokio::test]
    async fn a_404_is_unknown_and_falls_through_to_the_next_peer() {
        let root = Root::repeat_byte(7);
        let envelope = envelope_for(root);
        let (unknown, _) = serve("404 Not Found", Vec::new()).await;
        let (knows, _) = serve("200 OK", envelope.to_ssz()).await;

        assert_eq!(
            fetch_anchor_envelope(std::slice::from_ref(&unknown), root).await,
            None,
            "a 404 is not an envelope"
        );
        assert_eq!(
            fetch_anchor_envelope(&[unknown, knows], root).await,
            Some(envelope)
        );
    }

    #[tokio::test]
    async fn a_failing_or_wrong_envelope_is_ignored() {
        let root = Root::repeat_byte(7);
        let (broken, _) = serve("500 Internal Server Error", Vec::new()).await;
        let (garbage, _) = serve("200 OK", vec![1, 2, 3]).await;
        let (other, _) = serve("200 OK", envelope_for(Root::repeat_byte(8)).to_ssz()).await;

        assert_eq!(fetch_anchor_envelope(&[broken], root).await, None);
        assert_eq!(fetch_anchor_envelope(&[garbage], root).await, None);
        assert_eq!(
            fetch_anchor_envelope(&[other], root).await,
            None,
            "an envelope for another block must not be handed over"
        );
    }

    /// The whole fetch: a peer serving a state past its weak subjectivity
    /// period is refused as stale before the anchor block is asked for, and
    /// the same state at the period's last epoch goes on to that request.
    #[tokio::test]
    async fn a_stale_beacon_anchor_is_refused_before_its_block_is_asked_for() {
        let mut state = crate::beacon::mainnet_genesis_state().expect("the fixture decodes");
        *state.slot_mut() = 288;
        let config = Config::mainnet();
        let period = compute_weak_subjectivity_period(&state, &config).expect("a period");
        let (url, mut requests) = serve("200 OK", state.to_ssz()).await;
        let (genesis_time, root) = (state.genesis_time(), state.genesis_validators_root());

        let stale = || clock_at_epoch(genesis_time, 9 + period + 1);
        let Err(err) = fetch_beacon_anchor(&url, &config, &stale, None, genesis_time, root).await
        else {
            panic!("a stale anchor is refused");
        };
        assert!(
            matches!(err, CheckpointSyncError::StaleCheckpoint { .. }),
            "{err}"
        );
        let asked = requests.recv().await.expect("the state was asked for");
        assert!(asked.contains(BEACON_FINALIZED_STATE_PATH), "{asked}");
        assert!(requests.try_recv().is_err(), "no block was asked for");

        let last = || clock_at_epoch(genesis_time, 9 + period);
        let Err(err) = fetch_beacon_anchor(&url, &config, &last, None, genesis_time, root).await
        else {
            panic!("this peer serves no block");
        };
        assert!(
            matches!(err, CheckpointSyncError::BeaconBlockDecode { slot: 0, .. }),
            "past the weak subjectivity check, on to the block: {err}"
        );
    }

    /// The first second of `epoch` on a mainnet-timed chain whose genesis is
    /// at `genesis_time`.
    fn clock_at_epoch(genesis_time: u64, epoch: u64) -> std::time::SystemTime {
        let epoch_secs = Config::mainnet().seconds_per_slot * preset::slots_per_epoch();
        std::time::UNIX_EPOCH + Duration::from_secs(genesis_time + epoch * epoch_secs)
    }

    /// An anchor is held to the clock as it is accepted, not as its attempt
    /// started. Here the clock reads the anchor's last epoch inside its weak
    /// subjectivity period as the attempt starts and moves one epoch on once
    /// the peer is asked for the block, so the pair the peer served whole is
    /// refused as stale at that later epoch. The same peer's pair is accepted
    /// on a clock that stays in the last epoch.
    #[tokio::test]
    async fn an_anchor_whose_period_ends_during_its_download_is_refused() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (state, block) = super::tests::beacon_anchor_pair();
        let config = Config::mainnet();
        let period = compute_weak_subjectivity_period(&state, &config).expect("a period");
        let (genesis_time, root) = (state.genesis_time(), state.genesis_validators_root());
        let state_epoch = state.slot() / preset::slots_per_epoch();
        let last = state_epoch + period;

        let block_asked = std::sync::Arc::new(AtomicBool::new(false));
        let (url, mut requests) = {
            let block_asked = block_asked.clone();
            let (state, block) = (state.to_ssz(), block.to_ssz());
            serve_with(move |line| {
                if line.contains(BEACON_FINALIZED_STATE_PATH) {
                    ("200 OK", state.clone())
                } else {
                    block_asked.store(true, Ordering::SeqCst);
                    ("200 OK", block.clone())
                }
            })
            .await
        };
        let urls = [url];

        let crossing = || {
            let moved_on = block_asked.load(Ordering::SeqCst);
            clock_at_epoch(genesis_time, if moved_on { last + 1 } else { last })
        };
        let Err(err) =
            fetch_beacon_anchor_attempt(&urls, &config, &crossing, None, genesis_time, root).await
        else {
            panic!("an anchor past its period when it is accepted is refused");
        };
        match err {
            CheckpointSyncError::StaleCheckpoint {
                state_epoch: stale_epoch,
                ws_period,
                current_epoch,
            } => assert_eq!(
                (stale_epoch, ws_period, current_epoch),
                (state_epoch, period, last + 1)
            ),
            other => panic!("expected a stale checkpoint, got {other}"),
        }
        let asked = requests.recv().await.expect("the state was asked for");
        assert!(asked.contains(BEACON_FINALIZED_STATE_PATH), "{asked}");
        let asked = requests.recv().await.expect("the block was asked for");
        assert!(asked.contains(&beacon_block_path(state.slot())), "{asked}");

        let staying = || clock_at_epoch(genesis_time, last);
        let (accepted_state, accepted_block) =
            fetch_beacon_anchor_attempt(&urls, &config, &staying, None, genesis_time, root)
                .await
                .expect("in its period's last epoch the anchor is accepted");
        assert_eq!(accepted_state.hash_tree_root(), state.hash_tree_root());
        assert_eq!(accepted_block.to_ssz(), block.to_ssz());
    }

    /// Serves the state and block of `pair` to a node that asks for its
    /// finalized state, and `404` to one that asks for a state by its slot.
    async fn serve_pair(
        pair: &(BeaconState, SignedBeaconBlock),
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let (state, block) = (pair.0.to_ssz(), pair.1.to_ssz());
        serve_with(move |line| {
            if line.contains(BEACON_FINALIZED_STATE_PATH) {
                ("200 OK", state.clone())
            } else if line.contains("/eth/v2/debug/beacon/states/") {
                ("404 Not Found", Vec::new())
            } else {
                ("200 OK", block.clone())
            }
        })
        .await
    }

    /// One attempt at `urls` with the clock at the start of epoch
    /// `current_epoch`.
    async fn attempt(
        urls: &[String],
        state: &BeaconState,
        current_epoch: u64,
        checkpoint: Option<BeaconCheckpoint>,
    ) -> Result<(BeaconState, SignedBeaconBlock), CheckpointSyncError> {
        let genesis_time = state.genesis_time();
        let now = || clock_at_epoch(genesis_time, current_epoch);
        fetch_beacon_anchor_attempt(
            urls,
            &Config::mainnet(),
            &now,
            checkpoint,
            genesis_time,
            state.genesis_validators_root(),
        )
        .await
    }

    /// The checkpoint an anchor pair is the state and block of.
    fn checkpoint_of(pair: &(BeaconState, SignedBeaconBlock)) -> BeaconCheckpoint {
        BeaconCheckpoint {
            epoch: pair.0.slot() / preset::slots_per_epoch(),
            root: pair.1.message_hash_tree_root(),
        }
    }

    /// A peer whose finalized state is from the future is skipped for the next,
    /// before its block is asked for, with the flag, even naming that state's
    /// own checkpoint, as without it. So is one whose state is from the future
    /// only by the time the pair is accepted, on a clock set back meanwhile.
    #[tokio::test]
    async fn a_peer_serving_a_state_from_the_future_is_skipped() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let present = super::tests::beacon_anchor_pair();
        let future = super::tests::beacon_anchor_pair_at(320);
        let (ahead, mut asked) = serve_pair(&future).await;
        let (in_time, _) = serve_pair(&present).await;
        for checkpoint in [None, Some(checkpoint_of(&future))] {
            let urls = std::slice::from_ref(&ahead);
            let refused = attempt(urls, &future.0, 9, checkpoint).await;
            assert!(
                matches!(
                    refused,
                    Err(CheckpointSyncError::FutureCheckpoint {
                        state_slot: 320,
                        current_slot: 288,
                    })
                ),
                "{checkpoint:?}: {:?}",
                refused.err()
            );
            while let Ok(line) = asked.try_recv() {
                assert!(line.contains("/states/"), "no block was asked for: {line}");
            }
        }
        for checkpoint in [None, Some(checkpoint_of(&present))] {
            let urls = [ahead.clone(), in_time.clone()];
            let (state, _) = attempt(&urls, &present.0, 9, checkpoint)
                .await
                .expect("the next peer's");
            assert_eq!(state.slot(), 288, "{checkpoint:?}");
        }

        let reads = AtomicU32::new(0);
        let genesis_time = future.0.genesis_time();
        let set_back = || {
            let asked_at = reads.fetch_add(1, Ordering::SeqCst) == 0;
            clock_at_epoch(genesis_time, if asked_at { 10 } else { 9 })
        };
        let root = future.0.genesis_validators_root();
        let config = Config::mainnet();
        let refused =
            fetch_beacon_anchor(&ahead, &config, &set_back, None, genesis_time, root).await;
        assert!(
            matches!(refused, Err(CheckpointSyncError::FutureCheckpoint { .. })),
            "{:?}",
            refused.err()
        );
    }

    /// Under a trusted checkpoint the peer is asked for the state at its
    /// epoch's first slot, which it serves long after its own finality has
    /// moved on. A peer that has no state by that slot is asked for its
    /// finalized one, taken when it is the checkpoint's and refused when it is
    /// not; a peer that serves another state there is refused as it is. Without
    /// the flag only the finalized state is asked for.
    #[tokio::test]
    async fn a_trusted_checkpoint_is_asked_for_by_its_slot() {
        let pinned = super::tests::beacon_anchor_pair();
        let later = super::tests::beacon_anchor_pair_at(320);
        let trusted = checkpoint_of(&pinned);
        let by_slot = beacon_state_path(288);
        // What each path answers: the state at slot 288, the finalized state.
        let peer = |at_slot: Option<&(BeaconState, SignedBeaconBlock)>,
                    finalized: &(BeaconState, SignedBeaconBlock)| {
            let by_slot = format!("{by_slot} ");
            let at_slot = at_slot.map(|(state, _)| state.to_ssz());
            let finalized = finalized.0.to_ssz();
            let blocks: Vec<_> = [&pinned, &later]
                .map(|(state, block)| (beacon_block_path(state.slot()), block.to_ssz()))
                .into();
            serve_with(move |line| {
                if line.contains(&by_slot) {
                    match &at_slot {
                        Some(state) => ("200 OK", state.clone()),
                        None => ("404 Not Found", Vec::new()),
                    }
                } else if line.contains(BEACON_FINALIZED_STATE_PATH) {
                    ("200 OK", finalized.clone())
                } else {
                    let block = blocks.iter().find(|(path, _)| line.contains(path));
                    ("200 OK", block.expect("a block of either").1.clone())
                }
            })
        };
        let first_two = |mut asked: tokio::sync::mpsc::UnboundedReceiver<String>| {
            [asked.try_recv(), asked.try_recv()].map(|line| line.unwrap_or_default())
        };

        let (archive, asked) = peer(Some(&pinned), &later).await;
        let (state, block) = attempt(std::slice::from_ref(&archive), &pinned.0, 12, Some(trusted))
            .await
            .expect("served by its slot");
        assert_eq!(state.hash_tree_root(), pinned.0.hash_tree_root());
        assert_eq!(block.message_hash_tree_root(), trusted.root);
        let [first, second] = first_two(asked);
        assert!(first.contains(&by_slot), "{first}");
        assert!(second.contains(&beacon_block_path(288)), "{second}");

        let (recent, asked) = peer(None, &pinned).await;
        attempt(&[recent], &pinned.0, 12, Some(trusted))
            .await
            .expect("still its finalized state");
        let [first, second] = first_two(asked);
        assert!(first.contains(&by_slot), "{first}");
        assert!(second.contains(BEACON_FINALIZED_STATE_PATH), "{second}");

        for (case, at_slot) in [("moved on", None), ("another state there", Some(&later))] {
            let (peer, _) = peer(at_slot, &later).await;
            let refused = attempt(&[peer], &pinned.0, 12, Some(trusted)).await;
            assert!(
                matches!(
                    refused,
                    Err(CheckpointSyncError::WeakSubjectivityCheckpointMismatch { .. })
                ),
                "{case}: {:?}",
                refused.err()
            );
        }

        let (unpinned, _) = attempt(&[archive], &pinned.0, 12, None)
            .await
            .expect("whatever is finalized");
        assert_eq!(unpinned.slot(), 320);
    }

    /// A body longer than the reader takes is refused as soon as that shows: by
    /// its declared length, before any of it is read, or by the bytes that
    /// arrived, when none is declared. A body of exactly the limit is read
    /// whole.
    #[tokio::test]
    async fn a_body_past_the_limit_is_not_read_to_its_end() {
        let client = build_client().unwrap();
        let over = |limit: usize| limit as u64 + 1;
        for (answer, limit, lengths) in [
            (Answer::Declared(1 << 50), MIB, 1 << 50..=1 << 50),
            (Answer::Declared(over(MIB)), MIB, over(MIB)..=over(MIB)),
            // Within the chunk that takes it past the limit.
            (Answer::Chunks(64), 2 * MIB, over(2 * MIB)..=3 * MIB as u64),
        ] {
            let answer = std::sync::Mutex::new(Some(answer));
            let (url, _) =
                serve_answers(move |_| answer.lock().unwrap().take().expect("asked once")).await;
            let response = client.get(&url).send().await.expect("answered");
            match read_bounded(response, limit).await {
                Err(CheckpointSyncError::ResponseTooLarge {
                    limit: named,
                    length: seen,
                }) => {
                    assert_eq!(named, limit);
                    assert!(lengths.contains(&seen), "{seen}, within {lengths:?}");
                }
                other => panic!("{:?}", other.map(|body| body.len())),
            }
        }
        for answer in [Answer::Whole("200 OK", vec![7; 2 * MIB]), Answer::Chunks(2)] {
            let answer = std::sync::Mutex::new(Some(answer));
            let (url, _) =
                serve_answers(move |_| answer.lock().unwrap().take().expect("asked once")).await;
            let response = client.get(&url).send().await.expect("answered");
            let body = read_bounded(response, 2 * MIB).await.expect("at the limit");
            assert_eq!(body.len(), 2 * MIB);
        }
    }

    /// Every body checkpoint sync downloads is bounded: a state declared past
    /// its cap, and a block or an envelope that keeps coming past the most one
    /// takes on the wire, are that peer's failure, and the next peer's answer is
    /// taken.
    #[tokio::test]
    async fn an_oversized_response_fails_over_to_the_next_peer() {
        let pair = super::tests::beacon_anchor_pair();
        let (good, _) = serve_pair(&pair).await;
        let endless = MAX_BLOCK_BYTES / MIB + 2;

        let declared = MAX_BEACON_STATE_BYTES as u64 + 1;
        let (state_too_long, _) = serve_answers(move |_| Answer::Declared(declared)).await;
        let state = pair.0.to_ssz();
        let (block_too_long, _) = serve_answers(move |line| {
            if line.contains(BEACON_FINALIZED_STATE_PATH) {
                Answer::Whole("200 OK", state.clone())
            } else {
                Answer::Chunks(endless)
            }
        })
        .await;
        for (peer, cap) in [
            (state_too_long, MAX_BEACON_STATE_BYTES),
            (block_too_long, MAX_BLOCK_BYTES),
        ] {
            let refused = attempt(std::slice::from_ref(&peer), &pair.0, 9, None).await;
            assert!(
                matches!(
                    refused,
                    Err(CheckpointSyncError::ResponseTooLarge { limit, .. }) if limit == cap
                ),
                "{cap}: {:?}",
                refused.err()
            );
            let (state, _) = attempt(&[peer, good.clone()], &pair.0, 9, None)
                .await
                .expect("the next peer's");
            assert_eq!(state.slot(), pair.0.slot());
        }

        let root = Root::from([7u8; 32]);
        let envelope = envelope_for(root);
        let (endless_envelope, _) = serve_answers(move |_| Answer::Chunks(endless)).await;
        let (knows, _) = serve("200 OK", envelope.to_ssz()).await;
        let client = build_client().unwrap();
        assert!(matches!(
            fetch_envelope(&client, &endless_envelope, root).await,
            Err(EnvelopeFetchError::Body(
                CheckpointSyncError::ResponseTooLarge { limit, .. }
            )) if limit == MAX_BLOCK_BYTES
        ));
        assert_eq!(
            fetch_anchor_envelope(&[endless_envelope, knows], root).await,
            Some(envelope)
        );
    }

    /// A peer whose state holds a balance no state transition leaves, 33 ETH
    /// before electra here, is skipped for the next before its block is asked
    /// for: a node that took it could never weigh a vote. Its block commits to
    /// that state, so nothing else about the pair gives it away.
    #[tokio::test]
    async fn a_peer_serving_impossible_balances_is_skipped() {
        let good = super::tests::beacon_anchor_pair();
        let bad = super::tests::beacon_anchor_pair_of(288, |state| {
            state.validator_mut(3).unwrap().effective_balance = 33_000_000_000;
        });
        let (impossible, mut asked) = serve_pair(&bad).await;
        let (sound, _) = serve_pair(&good).await;
        let refused = attempt(std::slice::from_ref(&impossible), &bad.0, 9, None).await;
        assert!(
            matches!(refused, Err(CheckpointSyncError::ImpossibleBalances(_))),
            "{:?}",
            refused.err()
        );
        assert!(asked.try_recv().is_ok_and(|line| line.contains("/states/")));
        assert!(asked.try_recv().is_err(), "no block was asked for");
        let (state, _) = attempt(&[impossible, sound], &good.0, 9, None)
            .await
            .expect("the next peer's");
        assert_eq!(state.hash_tree_root(), good.0.hash_tree_root());
    }

    /// A finalized state at a fork's empty first slot is upgraded past its block.
    /// Without a checkpoint it is taken, anchors a directory and reads back as the
    /// state a resume starts from. Under one it is refused both times: the root
    /// names the block, and nothing vouches for a state past it.
    #[tokio::test]
    async fn a_state_upgraded_past_its_block_is_taken_only_without_a_checkpoint() {
        use ethlambda_types::beacon::fork::ForkName;

        let config = Config::mainnet().with_fork_epoch(ForkName::Altair, 1);
        let pair = super::tests::cross_fork_anchor_pair(&config);
        assert_eq!(pair.0.fork_name(), ForkName::Altair);
        assert_eq!(pair.1.fork_name(), ForkName::Phase0);
        let checkpoint = checkpoint_of(&pair);
        let (genesis_time, root) = (pair.0.genesis_time(), pair.0.genesis_validators_root());
        let now = || clock_at_epoch(genesis_time, 1);
        let skipped = |err: &CheckpointSyncError| {
            matches!(
                err,
                CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                    epoch: 1,
                    boundary_slot: 32,
                    block_slot: 31,
                }
            )
        };

        let (url, _) = serve_pair(&pair).await;
        let refused =
            fetch_beacon_anchor(&url, &config, &now, Some(checkpoint), genesis_time, root).await;
        let refused = refused.expect_err("no root vouches for the state");
        assert!(skipped(&refused), "{refused}");
        let (state, block) = fetch_beacon_anchor(&url, &config, &now, None, genesis_time, root)
            .await
            .expect("the schedule explains the two forks");

        let backend = std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let anchored = fork_choice::get_forkchoice_store(backend.clone(), state, block, &config);
        drop(anchored.expect("the store takes what checkpoint sync did"));
        let store = ethlambda_storage::Store::from_db_state(backend)
            .unwrap()
            .expect("a directory");
        let resumed = crate::resumed_state(&store, checkpoint.root, false).expect("its anchor");
        assert_eq!(resumed.fork_name(), ForkName::Altair);
        let refused = crate::resumed_state(&store, checkpoint.root, true).map(|_| ());
        assert!(refused.as_ref().is_err_and(skipped), "{refused:?}");
    }

    /// A peer whose changed state, in its block's own slot, comes under a header
    /// filled in with the block's own state root is told apart while there is
    /// another peer to ask: the store would refuse the pair only once this peer
    /// had been chosen, and end the start there. Here its balances are changed,
    /// so the header is the block's and only the state is not.
    #[tokio::test]
    async fn a_peer_serving_a_forged_state_root_is_skipped() {
        let good = super::tests::beacon_anchor_pair();
        let mut bad = good.clone();
        bad.0.latest_block_header_mut().state_root = good.0.hash_tree_root();
        *bad.0.balance_mut(0).unwrap() += 1;
        bad.0.apply_pending_mutations();
        let (forged, _) = serve_pair(&bad).await;
        let (sound, _) = serve_pair(&good).await;
        let refused = attempt(std::slice::from_ref(&forged), &bad.0, 9, None).await;
        assert!(
            matches!(refused, Err(CheckpointSyncError::AnchorPairingMismatch)),
            "{:?}",
            refused.err()
        );
        let (state, block) = attempt(&[forged, sound], &good.0, 9, None)
            .await
            .expect("the next peer's");
        assert_eq!(state.hash_tree_root(), good.0.hash_tree_root());
        let backend = std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let config = Config::mainnet();
        ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store(
            backend, state, block, &config,
        )
        .expect("the store takes what the attempt did");
    }
}
