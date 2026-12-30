//! The client side of the gloas execution payload envelope protocols: asking
//! peers for envelopes by root, and alongside range sync batches by range.
//!
//! The server side is in [`super::envelopes`]. Everything fetched here goes
//! through `beacon::envelope_checks` before the chain actor sees it.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope;
use ethlambda_types::primitives::H256;
use libp2p::PeerId;
use lru::LruCache;
use spawned_concurrency::tasks::{Context, send_after};
use tracing::{debug, error, trace};

use super::Request;
use super::handlers::{
    check_answer_length, choose_fetch_peer, neighbours, request_next_beacon_range_batch,
    retire_root_attempt,
};
use crate::beacon::decode::fork_at_slot;
use crate::beacon::envelope_checks;
use crate::beacon::messages::ExecutionPayloadEnvelopesByRangeRequest;
use crate::beacon::protocols::{MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_PAYLOADS};
use crate::{P2PServer, PendingRequest, PendingRequestKind, ReqRespProtocol, p2p_protocol};

// A range request is clamped to the smaller of the two ceilings, so a block
// batch is never wider than its envelope request can answer for.
const _: () = assert!(MAX_REQUEST_PAYLOADS >= MAX_REQUEST_BLOCKS_DENEB);

/// What one failed attempt at an envelope lookup leaves to do.
#[derive(Debug, PartialEq, Eq)]
enum FailedAttempt {
    /// Ask again after the backoff.
    Retry(Duration),
    /// The ladder is exhausted and the lookup is retired.
    GaveUp,
    /// Nothing is waiting on this root: a late or duplicate failure.
    Stale,
}

/// Charge `peer` with a failed attempt at `block_root`'s envelope, retiring the
/// lookup when the ladder runs out.
fn fail_envelope_attempt(server: &mut P2PServer, block_root: H256, peer: PeerId) -> FailedAttempt {
    let Some(pending) = server.pending_envelope_requests.get_mut(&block_root) else {
        return FailedAttempt::Stale;
    };
    let attempts = pending.attempts;
    match retire_root_attempt(pending, peer) {
        Some(backoff) => {
            debug!(%block_root, %peer, attempts, ?backoff, "Envelope fetch failed, scheduling retry");
            FailedAttempt::Retry(backoff)
        }
        None => {
            error!(%block_root, %peer, attempts,
                   "Envelope fetch failed after max retries, giving up");
            server.pending_envelope_requests.remove(&block_root);
            FailedAttempt::GaveUp
        }
    }
}

/// Retire one failed attempt at fetching `block_root`'s envelope.
///
/// [`handle_fetch_failure`]'s counterpart, with the same invariant: every path
/// that ends an attempt comes through here, or the root stays in
/// `pending_envelope_requests` and deduplicates every later ask for it. A
/// lookup that gives up is not lost for good: the chain actor asks again each
/// slot for every parent still missing its envelope.
pub(super) async fn handle_envelope_fetch_failure(
    server: &mut P2PServer,
    block_root: H256,
    peer: PeerId,
    ctx: &Context<P2PServer>,
) {
    if let FailedAttempt::Retry(backoff) = fail_envelope_attempt(server, block_root, peer) {
        send_after(
            backoff,
            ctx.clone(),
            p2p_protocol::RetryEnvelopeFetch { block_root },
        );
    }
}

/// Let range sync go on after a gloas batch's envelopes: whether they were
/// delivered, refused, or never came. Does nothing when no batch of
/// `session`'s is waiting (see [`take_envelope_gate`]).
pub(crate) async fn release_envelope_gate(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    session: Option<u64>,
) {
    if take_envelope_gate(server, session) {
        request_next_beacon_range_batch(server, ctx).await;
    }
}

/// Open the envelope gate of the range session `session`, returning whether
/// a batch was waiting on it. Only that session's: an envelope request can
/// outlive the session that sent it (a session that ran out of range or
/// peers ends without purging its requests), and so can the check after its
/// answer, which runs on its own task, and neither may let a later session's
/// next batch go before that session's own envelopes are forwarded.
pub(crate) fn take_envelope_gate(server: &mut P2PServer, session: Option<u64>) -> bool {
    match &mut server.range_sync_state {
        Some(state) if Some(state.id) == session => std::mem::take(&mut state.envelopes_pending),
        _ => false,
    }
}

/// How long after a batch's envelopes were first asked for a short answer is
/// still followed by a request for the rest of the span.
///
/// The follow-ups hold range sync's next batch back, and what counts as
/// progress is an envelope in the span, before any check of it. Unbounded, a
/// peer answering one envelope per request, each just inside the request
/// timeout, would hold a 128-slot batch for as long as the chain takes to
/// produce one, and range sync would never catch up. Bounded by this, the
/// worst a peer can do is a batch a minute, many times the chain's pace.
/// A server that answers promptly gets through a span of ordinary payloads in
/// a fraction of it, and what is not fetched by then is asked for by root.
/// The same patience a batch held for custody gets
/// (`RANGE_BATCH_CUSTODY_WAIT`).
pub(crate) const ENVELOPE_FOLLOW_UP_WINDOW: Duration = Duration::from_secs(30);

/// The span one `ExecutionPayloadEnvelopesByRange` request asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnvelopeSpan {
    pub(crate) start_slot: u64,
    pub(crate) end_slot: u64,
    /// Until when a short answer is followed up; see
    /// [`ENVELOPE_FOLLOW_UP_WINDOW`]. Set by the batch's first request and
    /// carried unchanged by every follow-up.
    pub(crate) follow_ups_until: Instant,
}

/// The slots of a batch's envelope window that an answer stopped short of, and
/// the peer that gave it.
///
/// A server may end its answer anywhere after the first envelope: the
/// specification's "Clients MAY limit the number of payload envelopes in the
/// response", which this node's own server uses to stop at a byte budget
/// ([`super::envelopes::ENVELOPES_BY_RANGE_BYTE_BUDGET`]). A server following
/// the specification sends a prefix of the window ("MUST be sent in
/// consecutive order"), so what it left out starts right after its last
/// envelope. That is the only part asked for again; see [`unanswered_tail`]
/// for an answer that is not a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnansweredEnvelopes {
    pub(crate) peer: PeerId,
    pub(crate) span: EnvelopeSpan,
}

/// The part of `[.., end_slot]` a range answer did not reach, given the
/// envelopes it carried, in range and in slot order.
///
/// `None` when the answer reached the end of the window, and when it carried
/// nothing: a peer with nothing for the window has nothing for its tail. The
/// window ends at the batch's highest block (see the caller of
/// [`request_beacon_envelopes_by_range`]), so slots past it are never asked
/// about. Within it, whether the answer stopped at a limit or the remaining
/// blocks simply have no payload on the chain (one never revealed, or not
/// built on) cannot be told apart from here, so both are asked about; the
/// second costs one request that comes back empty.
///
/// Only the tail, whatever the answer left out before its last envelope
/// ([`unlinked_neighbours`] sees some of that; an answer missing the window's
/// first envelopes looks like any other). The peer was asked for those slots
/// and sent the envelopes on both sides of them, so it does not hold what is
/// missing or will not send it, and asking it again would only keep range
/// sync's next batch waiting. A peer set on withholding can answer empty just
/// as well. What it left out comes from other peers, by root: the chain actor
/// asks as soon as the child of a block missing its payload is held, and every
/// slot after that.
fn unanswered_tail(envelopes: &[SignedExecutionPayloadEnvelope], end_slot: u64) -> Option<u64> {
    let last_slot = envelopes.last()?.message.payload.slot_number;
    (last_slot < end_slot).then(|| last_slot + 1)
}

/// The first two neighbouring envelopes of a range answer, in slot order, of
/// which the later does not build on the earlier: the slots of both.
///
/// What a server answers with is the canonical chain's payloads, and each of
/// those builds on the one before it however many slots without a payload lie
/// between: its `parent_hash` is the earlier one's `block_hash`. Two
/// neighbours that do not link therefore have a payload missing between them,
/// or one of them is not the canonical chain's, which the envelope checks
/// decide. Either way the answer is not the prefix of the window the
/// specification asks for.
///
/// Nothing is asked for again on the strength of this ([`unanswered_tail`]
/// says why); it is what tells a batch that fell back to by-root lookups from
/// one whose slots simply held no payload.
fn unlinked_neighbours(envelopes: &[SignedExecutionPayloadEnvelope]) -> Option<(u64, u64)> {
    neighbours(envelopes).find_map(|(earlier, later)| {
        let (earlier, later) = (&earlier.message.payload, &later.message.payload);
        (later.parent_hash != earlier.block_hash)
            .then_some((earlier.slot_number, later.slot_number))
    })
}

/// Whether the rest of a span may be asked for on behalf of `session`, the
/// range session waiting on the span (`None` when none is).
///
/// A session still waiting on these envelopes: yes. A span nothing waits on,
/// while no range session runs: yes. That is the ordinary end of a sync,
/// where the session's last batch exhausts it and its envelope request is
/// handed on ([`release_envelope_requests_of`]); those envelopes are the ones
/// nearest the head. Anything else is a span whose session is gone (ended
/// for cause, by `end_range_session`, or replaced) or one meeting a session
/// that is not its own, and neither is asked for again: the blocks of the
/// first were given up on, and the second has its own gate and pacing.
fn may_follow_up(server: &P2PServer, session: Option<u64>) -> bool {
    match (&server.range_sync_state, session) {
        (Some(state), Some(session)) => state.id == session && state.envelopes_pending,
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}

/// A range session ran out of range with its last batch's envelopes still
/// being asked for: nothing waits on that answer any more, so the request
/// stops naming the session. Its short answers are then followed up as
/// [`may_follow_up`] allows, where a request still naming a session that no
/// longer runs is one whose session was ended for cause.
pub(crate) fn release_envelope_requests_of(server: &mut P2PServer, ended: u64) {
    for kind in server.outbound_requests.values_mut() {
        if let PendingRequestKind::EnvelopeRange { session, .. } = kind
            && *session == Some(ended)
        {
            *session = None;
        }
    }
}

/// Ask for the envelopes a short range answer left out. Returns whether a
/// request went out; when a range session is waiting on the span, its
/// envelope gate then stays shut until that answer has been forwarded too.
///
/// Only once the first answer has been checked and handed to the chain actor,
/// so that the actor sees a batch's envelopes in slot order across the
/// requests as well as within each. Every such request starts past the last
/// envelope received, so a batch takes at most one request per slot it spans,
/// however little each answer carries, and none goes out once the span's
/// [`ENVELOPE_FOLLOW_UP_WINDOW`] has passed.
async fn follow_up_envelope_range(
    server: &mut P2PServer,
    session: Option<u64>,
    rest: UnansweredEnvelopes,
) -> bool {
    let UnansweredEnvelopes { peer, span } = rest;
    let EnvelopeSpan {
        start_slot,
        end_slot,
        follow_ups_until,
    } = span;
    if Instant::now() >= follow_ups_until {
        debug!(%peer, start_slot, end_slot, "Envelope range answers took too long, leaving the rest to the by-root path");
        return false;
    }
    if !may_follow_up(server, session) {
        return false;
    }
    let count = end_slot.saturating_sub(start_slot).saturating_add(1);
    debug!(%peer, start_slot, end_slot, "Envelope range answer stopped short, asking for the rest");
    send_envelopes_by_range_request(server, peer, start_slot, count, follow_ups_until).await
}

/// A range answer's envelopes have been forwarded: ask for the slots it
/// stopped short of (`rest`), or let range sync go on when there are none or
/// they cannot be asked for. What is still missing after that is asked for by
/// root, once its block is a parent missing its payload.
pub(crate) async fn resume_range_after_envelopes(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    session: Option<u64>,
    rest: Option<UnansweredEnvelopes>,
) {
    if let Some(rest) = rest
        && follow_up_envelope_range(server, session, rest).await
    {
        return;
    }
    release_envelope_gate(server, ctx, session).await;
}

/// How many block roots [`PayloadVoteFetches`] remembers. A vote for a
/// payload names a recent block, so a handful of slots' worth is plenty; a
/// root evicted early is only asked for again.
const PAYLOAD_VOTE_FETCHES_CAPACITY: NonZeroUsize = NonZeroUsize::new(64).unwrap();

/// When a vote's payload claim last started an envelope lookup, per block root.
///
/// `gloas/p2p-interface.md` IGNOREs an attestation or aggregate that votes for
/// a payload (`data.index == 1`) this node has not verified, and says the node
/// SHOULD then request the envelope by root. Every committee member casts such
/// a vote, so one block's envelope would be asked for hundreds of times a slot,
/// and `pending_envelope_requests` dedupes only while a lookup is in flight.
/// Once it ends, the envelope may have arrived and still wait on its columns or
/// the execution client (unverified, so the votes are still IGNOREd), or the
/// retry ladder may have given up. Either way a vote does not start another
/// lookup for that root until a slot has passed.
pub(crate) struct PayloadVoteFetches(LruCache<H256, Instant>);

impl Default for PayloadVoteFetches {
    fn default() -> Self {
        Self(LruCache::new(PAYLOAD_VOTE_FETCHES_CAPACITY))
    }
}

impl PayloadVoteFetches {
    /// Whether a vote for `block_root`'s payload may start a lookup at `now`,
    /// recording that it did.
    fn admit(&mut self, block_root: H256, now: Instant, cooldown: Duration) -> bool {
        if let Some(asked) = self.0.get(&block_root)
            && now.saturating_duration_since(*asked) < cooldown
        {
            return false;
        }
        self.0.put(block_root, now);
        true
    }
}

/// Ask for `block_root`'s envelope because a gossip vote said its payload is
/// present and this node has not verified it (the vote's verdict was
/// `Ignore(PayloadEnvelopeUnseen)`, which only a vote whose signatures verified
/// can reach). At most once a slot per root; see [`PayloadVoteFetches`].
pub(crate) async fn fetch_envelope_for_payload_vote(server: &mut P2PServer, block_root: H256) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let cooldown = Duration::from_millis(wire.config.slot_duration_ms);
    if server.pending_envelope_requests.contains_key(&block_root)
        || !server
            .payload_vote_fetches
            .admit(block_root, Instant::now(), cooldown)
    {
        return;
    }
    debug!(%block_root, "A vote names a payload not verified here, asking for its envelope");
    fetch_envelope_from_peer(server, block_root).await;
}

/// Fetch the envelope of `block_root` from a random connected peer.
///
/// [`fetch_block_from_peer`]'s counterpart for envelopes: same peer choice, and
/// the `pending_envelope_requests` entry is what dedupes a repeated ask and
/// what the retry path reads. Beacon-only, since the lean wire has no
/// envelopes. Returns whether a request went out.
pub async fn fetch_envelope_from_peer(server: &mut P2PServer, block_root: H256) -> bool {
    if !server.wire.is_beacon() {
        debug!(%block_root, "Cannot fetch an envelope on the lean wire");
        return false;
    }
    if server.connected_peers.is_empty() {
        debug!(%block_root, "Cannot fetch envelope: no connected peers");
        return false;
    }

    let Some((peer, excluded)) = choose_fetch_peer(
        &server.connected_peers,
        server
            .pending_envelope_requests
            .get_mut(&block_root)
            .map(|pending| &mut pending.failed_peers),
        &block_root,
    ) else {
        debug!(%block_root, "Failed to select random peer");
        return false;
    };

    trace!(%peer, %block_root, excluded, "Sending ExecutionPayloadEnvelopesByRoot request");
    let Some(request_id) = server
        .swarm_handle
        .send_request(
            peer,
            Request::ExecutionPayloadEnvelopesByRoot(vec![block_root]),
            ReqRespProtocol::ExecutionPayloadEnvelopesByRoot,
        )
        .await
    else {
        debug!(%block_root, "Failed to send ExecutionPayloadEnvelopesByRoot request (swarm adapter closed)");
        return false;
    };
    server
        .outbound_requests
        .insert(request_id, PendingRequestKind::EnvelopeRoot(block_root));
    server
        .pending_envelope_requests
        .entry(block_root)
        .or_insert(PendingRequest {
            attempts: 1,
            failed_peers: HashSet::new(),
            in_flight: None,
            busy_retries: 0,
        });
    true
}

/// Check that an `ExecutionPayloadEnvelopesByRoot` answer is one its request
/// allows (gloas `p2p-interface.md`): no more envelopes than `requested` names
/// roots, each of a block asked for, and none sent twice.
///
/// Judged on the answer as received, with nothing filtered out first: nothing
/// downstream asks whether an envelope was wanted, so an unrequested one would
/// otherwise be checked and handed to the chain actor on the peer's say-so.
fn check_envelope_root_answer(
    envelopes: &[SignedExecutionPayloadEnvelope],
    requested: &[H256],
) -> Result<(), String> {
    let most = u64::try_from(requested.len()).unwrap_or(u64::MAX);
    check_answer_length(envelopes.len(), most)?;
    let mut seen = HashSet::with_capacity(envelopes.len());
    for envelope in envelopes {
        let root = envelope.message.beacon_block_root;
        if !requested.contains(&root) {
            return Err(format!("block {root} was not asked for"));
        }
        if !seen.insert(root) {
            return Err(format!("two envelopes for block {root}"));
        }
    }
    Ok(())
}

/// Take delivery of an `ExecutionPayloadEnvelopesByRoot` answer.
///
/// An empty answer, or one the request does not allow
/// ([`check_envelope_root_answer`]), is a failed attempt: it spends one, as
/// [`handle_envelope_fetch_failure`] does, and asks again after the backoff.
/// Any other goes through the envelope checks (`beacon::envelope_checks`),
/// which hand the chain actor the envelopes that pass.
pub(super) async fn handle_envelopes_by_root_response(
    server: &mut P2PServer,
    peer: PeerId,
    block_root: H256,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
    ctx: &Context<P2PServer>,
) {
    match settle_by_root_answer(server, peer, block_root, envelopes) {
        ByRootAnswer::Forward(envelopes) => {
            if server.blockchain.is_none() {
                debug!(%peer, %block_root, "No blockchain handler available");
                return;
            }
            envelope_checks::check_and_forward(server, envelopes);
        }
        ByRootAnswer::Failed(FailedAttempt::Retry(backoff)) => {
            send_after(
                backoff,
                ctx.clone(),
                p2p_protocol::RetryEnvelopeFetch { block_root },
            );
        }
        ByRootAnswer::Failed(FailedAttempt::GaveUp | FailedAttempt::Stale) => {}
    }
}

/// What a by-root answer comes to.
#[derive(Debug, PartialEq)]
enum ByRootAnswer {
    /// The envelopes that answer the request; the lookup is retired.
    Forward(Vec<SignedExecutionPayloadEnvelope>),
    /// Nothing answered it: an attempt is spent.
    Failed(FailedAttempt),
}

fn settle_by_root_answer(
    server: &mut P2PServer,
    peer: PeerId,
    block_root: H256,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
) -> ByRootAnswer {
    let received = envelopes.len();
    trace!(%peer, %block_root, received, "Received ExecutionPayloadEnvelopesByRoot response");

    // Refused whole: an attempt spent on this peer, like an answer with
    // nothing in it.
    if let Err(reason) = check_envelope_root_answer(&envelopes, &[block_root]) {
        debug!(%peer, %block_root, received, %reason, "Refusing an ExecutionPayloadEnvelopesByRoot answer");
        return ByRootAnswer::Failed(fail_envelope_attempt(server, block_root, peer));
    }

    if envelopes.is_empty() {
        debug!(%peer, %block_root, "ExecutionPayloadEnvelopesByRoot response carried no envelope");
        return ByRootAnswer::Failed(fail_envelope_attempt(server, block_root, peer));
    }

    server.pending_envelope_requests.remove(&block_root);
    ByRootAnswer::Forward(envelopes)
}

/// Whether a range sync batch over `span` can contain a gloas block, and so an
/// envelope worth asking for. Earlier forks have no envelopes, and the server
/// answers such a request empty at best.
fn range_reaches_gloas(config: &Config, span: &std::ops::RangeInclusive<u64>) -> bool {
    fork_at_slot(config, *span.end()).has_payload_envelopes()
}

/// Ask `peer` for the envelopes in `[start_slot, start_slot + count)`, the span
/// of a `BeaconBlocksByRange` answer that was just handed to the chain actor,
/// up to its highest block: no envelope lies past that.
///
/// Sent after that answer rather than beside the blocks request, so the
/// ordering the chain actor needs does not depend on which of two streams
/// finishes first: the blocks are already in its mailbox when this request
/// goes out, and its answer is forwarded by a task spawned later still, so
/// the actor sees every envelope after the blocks of the batch (its mailbox is
/// FIFO). It never holds the batch's block delivery on this answer.
///
/// The chain actor keeps an envelope whose block has not imported only
/// briefly and in small numbers, so range delivery relies on the batches
/// reaching it in order. A batch's envelopes must therefore land before the
/// next batch's blocks do, and the next request is held back until the answer
/// has been checked and forwarded: this sets
/// `RangeSyncState::envelopes_pending`, and [`release_envelope_gate`] clears
/// it. An answer that stops short of the span is followed by a request for
/// the rest, with the gate still shut ([`resume_range_after_envelopes`]); an
/// envelope still missing after that is asked for by root once its block is a
/// parent missing one.
///
/// Returns whether a request went out, which is also whether range sync is now
/// waiting on it. Does nothing for a span that ends before gloas.
pub(crate) async fn request_beacon_envelopes_by_range(
    server: &mut P2PServer,
    peer: PeerId,
    start_slot: u64,
    count: u64,
) -> bool {
    let follow_ups_until = Instant::now() + ENVELOPE_FOLLOW_UP_WINDOW;
    send_envelopes_by_range_request(server, peer, start_slot, count, follow_ups_until).await
}

/// [`request_beacon_envelopes_by_range`] for a span whose follow-up deadline
/// is already running: the batch's first request starts it, and a follow-up
/// keeps the one it was given.
async fn send_envelopes_by_range_request(
    server: &mut P2PServer,
    peer: PeerId,
    start_slot: u64,
    count: u64,
    follow_ups_until: Instant,
) -> bool {
    let Some(wire) = server.wire.beacon() else {
        return false;
    };
    // The ceiling the server truncates to, so the span recorded below is the
    // one the peer actually answers for.
    let count = count.min(MAX_REQUEST_PAYLOADS);
    if count == 0 {
        return false;
    }
    let end_slot = start_slot.saturating_add(count - 1);
    if !range_reaches_gloas(&wire.config, &(start_slot..=end_slot)) {
        return false;
    }

    trace!(%peer, start_slot, count, "Sending ExecutionPayloadEnvelopesByRange request");
    let request = ExecutionPayloadEnvelopesByRangeRequest { start_slot, count };
    let Some(request_id) = server
        .swarm_handle
        .send_request(
            peer,
            Request::ExecutionPayloadEnvelopesByRange(request),
            ReqRespProtocol::ExecutionPayloadEnvelopesByRange,
        )
        .await
    else {
        debug!(%peer, "Failed to send ExecutionPayloadEnvelopesByRange request (swarm adapter closed)");
        return false;
    };
    let session = server.range_sync_state.as_ref().map(|state| state.id);
    server.outbound_requests.insert(
        request_id,
        PendingRequestKind::EnvelopeRange {
            start_slot,
            end_slot,
            session,
            follow_ups_until,
        },
    );
    if let Some(state) = &mut server.range_sync_state {
        state.envelopes_pending = true;
    }
    true
}

/// Check that an `ExecutionPayloadEnvelopesByRange` answer is one its request
/// allows (gloas `p2p-interface.md`, by reference to `BeaconBlocksByRange`):
/// no more envelopes than the slots `start_slot..=end_slot`, nor than any one
/// request may be answered with; each at a slot asked for; and in strictly
/// ascending slot order, so none comes twice. That order is what lets the
/// chain actor see a parent's envelope before its child's, so an answer
/// without it is refused rather than sorted. A block has one envelope, at its
/// own slot, so none may be named at two.
///
/// `end_slot` is the last slot asked for, not the one after it, so a request
/// running past `u64::MAX` is held to the slots up to that one, itself
/// included.
///
/// Two neighbours whose payloads do not build on one another are no fault
/// here; see [`unlinked_neighbours`].
fn check_envelope_range_answer(
    envelopes: &[SignedExecutionPayloadEnvelope],
    start_slot: u64,
    end_slot: u64,
) -> Result<(), String> {
    let slots = end_slot.saturating_sub(start_slot).saturating_add(1);
    check_answer_length(envelopes.len(), slots.min(MAX_REQUEST_PAYLOADS))?;
    let slot_of = |envelope: &SignedExecutionPayloadEnvelope| envelope.message.payload.slot_number;
    for slot in envelopes.iter().map(slot_of) {
        if !(start_slot..=end_slot).contains(&slot) {
            return Err(format!("slot {slot} was not asked for"));
        }
    }
    for (earlier, later) in neighbours(envelopes) {
        let (earlier, later) = (slot_of(earlier), slot_of(later));
        if later <= earlier {
            return Err(format!("slot {later} follows slot {earlier}"));
        }
    }
    let mut seen = HashSet::with_capacity(envelopes.len());
    for envelope in envelopes {
        let root = envelope.message.beacon_block_root;
        if !seen.insert(root) {
            return Err(format!("two envelopes for block {root}"));
        }
    }
    Ok(())
}

/// Take delivery of an `ExecutionPayloadEnvelopesByRange` answer.
///
/// No retry ladder, unlike the by-root path: a short or empty answer is not
/// an attempt spent. An answer that stops before the end of the span is a
/// server limiting its response, which this node's own does at a byte budget,
/// so once it has been forwarded the same peer is asked for the slots after
/// its last envelope ([`resume_range_after_envelopes`]), and range sync stays
/// held meanwhile. An empty answer, or one that reaches the end, releases
/// range sync, and so does one the request does not allow
/// ([`check_envelope_range_answer`]), of which nothing is taken. The envelopes
/// still missing then are asked for by root, since the chain actor re-asks
/// every slot for each parent still missing one. That includes whatever the
/// answer left out before its last envelope, which is noticed where it shows
/// ([`unlinked_neighbours`]) and not asked of this peer again.
pub(super) async fn handle_envelopes_by_range_response(
    server: &mut P2PServer,
    peer: PeerId,
    span: EnvelopeSpan,
    session: Option<u64>,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
    ctx: &Context<P2PServer>,
) {
    let EnvelopeSpan {
        start_slot,
        end_slot,
        ..
    } = span;
    let received = envelopes.len();
    trace!(%peer, start_slot, end_slot, received, "Received ExecutionPayloadEnvelopesByRange response");

    if server.blockchain.is_none() {
        debug!(%peer, "No blockchain handler available");
        release_envelope_gate(server, ctx, session).await;
        return;
    }

    // Refused whole, and settled as an empty answer would be: range sync is
    // released, and the envelopes still missing are asked for by root.
    if let Err(reason) = check_envelope_range_answer(&envelopes, start_slot, end_slot) {
        debug!(
            %peer,
            start_slot,
            end_slot,
            received,
            %reason,
            "Refusing an ExecutionPayloadEnvelopesByRange answer"
        );
        release_envelope_gate(server, ctx, session).await;
        return;
    }
    if let Some((earlier_slot, later_slot)) = unlinked_neighbours(&envelopes) {
        debug!(
            %peer,
            start_slot,
            end_slot,
            earlier_slot,
            later_slot,
            "ExecutionPayloadEnvelopesByRange answer is not a run of payloads built on one \
             another; what it left out is asked for by root"
        );
    }
    let rest = unanswered_tail(&envelopes, end_slot).map(|start_slot| UnansweredEnvelopes {
        peer,
        span: EnvelopeSpan { start_slot, ..span },
    });
    // The release names the session that asked: the check runs on its own
    // task, and that session may have ended by the time it finishes. With no
    // session and nothing left to ask for there is nothing to resume.
    let resume = ctx.clone();
    let done: envelope_checks::Done = Box::new(move || {
        if session.is_some() || rest.is_some() {
            send_after(
                Duration::ZERO,
                resume,
                p2p_protocol::ResumeRangeAfterEnvelopes { session, rest },
            );
        }
    });
    envelope_checks::check_and_forward_then(server, envelopes, Some(done));
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use ethlambda_network_api::{BlockArrival, BlockSource};
    use ethlambda_types::beacon::containers::SignedBeaconBlock;
    use ethlambda_types::beacon::fork::ForkName;

    use super::*;
    use crate::req_resp::handlers::tests::unconnected_server;
    use crate::{BACKOFF_MULTIPLIER, ConnectionDirection, INITIAL_BACKOFF_MS, MAX_FETCH_RETRIES};

    fn envelope_for(slot: u64, block_root: H256) -> SignedExecutionPayloadEnvelope {
        crate::beacon::encoding::test_support::envelope(block_root, slot, H256::ZERO)
    }

    fn fulu_block_at(slot: u64) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::electra;
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// What a range answer left out starts after its last envelope; an answer
    /// that reached the end of the span, or carried nothing, left nothing to
    /// ask this peer for.
    #[test]
    fn a_range_answer_that_stops_short_leaves_the_slots_after_its_last_envelope() {
        let root = H256::repeat_byte(1);
        let answer = |slots: &[u64]| -> Vec<_> {
            slots.iter().map(|slot| envelope_for(*slot, root)).collect()
        };

        assert_eq!(unanswered_tail(&answer(&[10, 11, 12]), 20), Some(13));
        // Only the tail is asked about. The slots between two envelopes held
        // no payload, or held one this peer did not send, and it is not asked
        // for those again either way.
        assert_eq!(unanswered_tail(&answer(&[10, 15]), 20), Some(16));
        assert_eq!(unanswered_tail(&answer(&[19]), 20), Some(20));
        assert_eq!(unanswered_tail(&answer(&[10, 20]), 20), None);
        assert_eq!(unanswered_tail(&[], 20), None);
    }

    /// A range answer that leaves a payload out between two it carries is told
    /// apart from one whose slots in between held none: every payload builds
    /// on the one before it, so the envelopes on either side do not link.
    #[test]
    fn a_range_answer_missing_a_payload_between_two_it_carries_is_noticed() {
        let root = H256::repeat_byte(1);
        let hash = |slot: u64| H256::repeat_byte(slot as u8);
        // The canonical payloads of slots 10, 15 and 20, each built on the one
        // before; the slots between hold none.
        let payload = |slot: u64, built_on: u64| {
            let mut envelope =
                crate::beacon::encoding::test_support::envelope(root, slot, hash(slot));
            envelope.message.payload.parent_hash = hash(built_on);
            envelope
        };
        let (first, second, third) = (payload(10, 9), payload(15, 10), payload(20, 15));

        let whole = [first.clone(), second.clone(), third.clone()];
        assert_eq!(unlinked_neighbours(&whole), None);
        assert_eq!(unlinked_neighbours(&whole[..1]), None);
        assert_eq!(unlinked_neighbours(&[]), None);

        // Slot 15's payload left out: slot 20's does not build on slot 10's.
        let holed = [first, third];
        assert_eq!(unlinked_neighbours(&holed), Some((10, 20)));
        // The answer reached the end of the span, so the peer that left the
        // payload out is not asked again: it comes by root.
        assert_eq!(unanswered_tail(&holed, 20), None);
    }

    /// A beacon server on a chain that is gloas from genesis, with one
    /// connected peer.
    async fn gloas_server_with_a_peer() -> (P2PServer, PeerId) {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = PeerId::random();
        server
            .connected_peers
            .insert(peer, ConnectionDirection::Outbound);
        (server, peer)
    }

    /// The slots `start_slot..=63` of a span, still inside its follow-up
    /// window.
    fn rest_from(peer: PeerId, start_slot: u64) -> UnansweredEnvelopes {
        UnansweredEnvelopes {
            peer,
            span: EnvelopeSpan {
                start_slot,
                end_slot: 63,
                follow_ups_until: Instant::now() + ENVELOPE_FOLLOW_UP_WINDOW,
            },
        }
    }

    fn start_session(server: &mut P2PServer, peer: PeerId, range: std::ops::Range<u64>) -> u64 {
        let peer_head = range.end - 1;
        server.range_sync_state = Some(crate::RangeSyncState::new(range, peer, peer_head));
        server.range_sync_state.as_ref().unwrap().id
    }

    /// The one envelope range request outstanding.
    fn the_envelope_range_request(server: &P2PServer) -> (u64, u64, Option<u64>, Instant) {
        let mut asked = server.outbound_requests.iter();
        let (id, kind) = asked.next().expect("a request went out");
        assert!(asked.next().is_none(), "one request, not several");
        assert_eq!(
            id.protocol,
            ReqRespProtocol::ExecutionPayloadEnvelopesByRange
        );
        match kind {
            PendingRequestKind::EnvelopeRange {
                start_slot,
                end_slot,
                session,
                follow_ups_until,
            } => (*start_slot, *end_slot, *session, *follow_ups_until),
            _ => panic!("not an envelope range request"),
        }
    }

    /// A short answer is followed by a request to the same peer for the rest
    /// of the span, under the deadline the span already had, and the next
    /// batch stays held back until that one is answered too.
    #[tokio::test]
    async fn a_short_range_answer_is_followed_by_a_request_for_the_rest() {
        let (mut server, peer) = gloas_server_with_a_peer().await;
        let session = start_session(&mut server, peer, 0..100_000);

        // The batch's own request, answered up to slot 40 of 0..=63.
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);
        let (_, _, _, deadline) = the_envelope_range_request(&server);
        server.outbound_requests.clear();
        let rest = UnansweredEnvelopes {
            peer,
            span: EnvelopeSpan {
                start_slot: 41,
                end_slot: 63,
                follow_ups_until: deadline,
            },
        };

        assert!(follow_up_envelope_range(&mut server, Some(session), rest).await);

        assert_eq!(
            the_envelope_range_request(&server),
            (41, 63, Some(session), deadline),
            "the follow-up asks for the rest and does not restart the window"
        );
        let state = server.range_sync_state.as_ref().unwrap();
        assert!(state.envelopes_pending);
        assert!(state.next_batch(&[]).is_none());
    }

    /// Follow-ups hold the next batch back, so they stop when the span's
    /// window is over, however much of the span is still unanswered.
    #[tokio::test]
    async fn a_span_is_not_followed_up_past_its_window() {
        let (mut server, peer) = gloas_server_with_a_peer().await;
        let session = start_session(&mut server, peer, 0..100_000);
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);
        server.outbound_requests.clear();
        let mut rest = rest_from(peer, 41);
        rest.span.follow_ups_until = Instant::now();

        assert!(!follow_up_envelope_range(&mut server, Some(session), rest).await);

        assert!(server.outbound_requests.is_empty());
    }

    /// A session's last batch exhausts it, so the session is gone before that
    /// batch's envelope answer arrives. Its request is handed on, and the
    /// rest of the span is still asked for, for as long as answers keep
    /// stopping short.
    #[tokio::test]
    async fn the_last_batch_of_a_session_is_followed_up_after_the_session_ran_out() {
        let (mut server, peer) = gloas_server_with_a_peer().await;
        let session = start_session(&mut server, peer, 0..64);
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);
        assert_eq!(the_envelope_range_request(&server).2, Some(session));

        // What `handle_beacon_blocks_by_range_response` does once the batch
        // that exhausts the session is delivered.
        server.range_sync_state = None;
        release_envelope_requests_of(&mut server, session);

        // The request no longer names the session, so that is what its
        // answer is handled under.
        assert_eq!(the_envelope_range_request(&server).2, None);
        server.outbound_requests.clear();
        assert!(follow_up_envelope_range(&mut server, None, rest_from(peer, 41)).await);
        // That follow-up names no session either, and its own short answer
        // is followed up the same way.
        let (start_slot, end_slot, asked_by, _) = the_envelope_range_request(&server);
        assert_eq!((start_slot, end_slot, asked_by), (41, 63, None));
        server.outbound_requests.clear();
        assert!(follow_up_envelope_range(&mut server, None, rest_from(peer, 50)).await);
        assert_eq!(the_envelope_range_request(&server).0, 50);
    }

    /// A session ended for cause (`end_range_session`: its peers gone, its
    /// watermark expired) gave its blocks up, and an answer of its that was
    /// already being checked asks for nothing more.
    #[tokio::test]
    async fn a_session_ended_for_cause_is_not_followed_up() {
        let (mut server, peer) = gloas_server_with_a_peer().await;
        let session = start_session(&mut server, peer, 0..100_000);
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);

        server.end_range_session();

        assert!(server.outbound_requests.is_empty());
        assert!(!follow_up_envelope_range(&mut server, Some(session), rest_from(peer, 41)).await);
        assert!(server.outbound_requests.is_empty());
    }

    /// The rest of a span is never asked for across another session: not for
    /// a session that ended once a later one runs, not for a span nothing
    /// waits on, and not once the asking session's own gate is open.
    #[tokio::test]
    async fn the_rest_of_a_span_is_not_asked_for_across_another_session() {
        let (mut server, peer) = gloas_server_with_a_peer().await;
        let rest = rest_from(peer, 41);

        // A session that ended, with a later one waiting on its own envelopes.
        let ended = start_session(&mut server, peer, 0..100_000);
        let running = start_session(&mut server, peer, 0..100_000);
        assert_ne!(ended, running);
        server.range_sync_state.as_mut().unwrap().envelopes_pending = true;
        assert!(!follow_up_envelope_range(&mut server, Some(ended), rest).await);
        // Nor for a span nothing waits on.
        assert!(!follow_up_envelope_range(&mut server, None, rest).await);

        // The running session, once its gate is open.
        server.range_sync_state.as_mut().unwrap().envelopes_pending = false;
        assert!(!follow_up_envelope_range(&mut server, Some(running), rest).await);
        assert!(server.outbound_requests.is_empty());
        // The later session's gate was never touched.
        assert!(!server.range_sync_state.as_ref().unwrap().envelopes_pending);
    }

    #[test]
    fn only_a_span_reaching_gloas_asks_for_envelopes() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 10);
        let first_gloas_slot = 10 * ethlambda_types::beacon::preset::slots_per_epoch();

        assert!(!range_reaches_gloas(&config, &(0..=first_gloas_slot - 1)));
        // A span that starts before gloas and ends inside it overlaps.
        assert!(range_reaches_gloas(
            &config,
            &(first_gloas_slot - 3..=first_gloas_slot)
        ));
        assert!(range_reaches_gloas(
            &config,
            &(first_gloas_slot + 5..=first_gloas_slot + 9)
        ));
        // A chain with no gloas scheduled never does.
        let unscheduled = Config::mainnet().with_fork_epoch(
            ForkName::Gloas,
            ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH,
        );
        assert!(!range_reaches_gloas(&unscheduled, &(0..=u64::MAX / 2)));
    }

    #[test]
    fn an_envelope_lookup_backs_off_by_doubling_then_gives_up() {
        let mut pending = PendingRequest {
            attempts: 1,
            failed_peers: HashSet::new(),
            in_flight: None,
            busy_retries: 0,
        };
        let peer = PeerId::random();

        let first = retire_root_attempt(&mut pending, peer).expect("first retry");
        let second = retire_root_attempt(&mut pending, peer).expect("second retry");

        assert_eq!(first, Duration::from_millis(INITIAL_BACKOFF_MS));
        assert_eq!(second, first * BACKOFF_MULTIPLIER as u32);
        assert!(pending.failed_peers.contains(&peer));
        assert_eq!(pending.attempts, 3);

        pending.attempts = MAX_FETCH_RETRIES;
        assert_eq!(retire_root_attempt(&mut pending, peer), None);
    }

    #[test]
    fn a_failed_peer_is_skipped_until_every_peer_has_failed() {
        let root = H256::repeat_byte(1);
        let (a, b) = (PeerId::random(), PeerId::random());
        let connected: HashMap<PeerId, ()> = [(a, ()), (b, ())].into();
        let mut failed: HashSet<PeerId> = [a].into();

        for _ in 0..16 {
            assert_eq!(
                choose_fetch_peer(&connected, Some(&mut failed), &root),
                Some((b, 1))
            );
        }

        // With every peer failed the set is cleared, so a new round starts.
        failed.insert(b);
        let (_, excluded) = choose_fetch_peer(&connected, Some(&mut failed), &root).unwrap();
        assert_eq!(excluded, 0);
        assert!(failed.is_empty());

        assert_eq!(choose_fetch_peer::<()>(&HashMap::new(), None, &root), None);
    }

    #[tokio::test]
    async fn an_envelope_fetch_with_nobody_to_ask_leaves_nothing_pending() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;

        let sent = fetch_envelope_from_peer(&mut server, H256::repeat_byte(1)).await;

        assert!(!sent);
        assert!(server.pending_envelope_requests.is_empty());
        assert!(server.outbound_requests.is_empty());
    }

    #[tokio::test]
    async fn an_envelope_fetch_on_the_lean_wire_sends_nothing() {
        let mut server = unconnected_server().await;
        server
            .connected_peers
            .insert(PeerId::random(), ConnectionDirection::Inbound);

        assert!(!fetch_envelope_from_peer(&mut server, H256::repeat_byte(1)).await);
        assert!(server.pending_envelope_requests.is_empty());
    }

    /// One request goes out per root however often the chain actor asks, and
    /// it names the root alone.
    #[tokio::test]
    async fn an_envelope_fetch_is_tracked_and_deduplicated() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        server
            .connected_peers
            .insert(PeerId::random(), ConnectionDirection::Outbound);
        let root = H256::repeat_byte(7);

        crate::fetch_missing_envelope(&mut server, root).await;
        crate::fetch_missing_envelope(&mut server, root).await;

        assert_eq!(server.pending_envelope_requests[&root].attempts, 1);
        let asked: Vec<_> = server.outbound_requests.iter().collect();
        assert_eq!(
            asked.len(),
            1,
            "a duplicate ask must not send a second request"
        );
        let (id, kind) = asked[0];
        assert_eq!(
            id.protocol,
            ReqRespProtocol::ExecutionPayloadEnvelopesByRoot
        );
        assert!(matches!(kind, PendingRequestKind::EnvelopeRoot(r) if *r == root));
    }

    #[test]
    fn a_vote_starts_a_lookup_for_a_root_at_most_once_a_slot() {
        let mut fetches = PayloadVoteFetches::default();
        let slot = Duration::from_secs(12);
        let start = Instant::now();
        let (root, other) = (H256::repeat_byte(1), H256::repeat_byte(2));

        assert!(fetches.admit(root, start, slot));
        assert!(!fetches.admit(root, start + Duration::from_secs(11), slot));
        assert!(fetches.admit(other, start + Duration::from_secs(1), slot));
        assert!(fetches.admit(root, start + slot, slot));
    }

    /// Votes keep arriving after a lookup ended (the envelope may be held on
    /// its columns, or the ladder gave up), and none of them asks again within
    /// the slot.
    #[tokio::test]
    async fn a_vote_after_the_lookup_ended_waits_for_the_next_slot() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        server
            .connected_peers
            .insert(PeerId::random(), ConnectionDirection::Outbound);
        let root = H256::repeat_byte(7);

        fetch_envelope_for_payload_vote(&mut server, root).await;
        assert_eq!(server.outbound_requests.len(), 1);
        server.outbound_requests.clear();
        server.pending_envelope_requests.remove(&root);

        fetch_envelope_for_payload_vote(&mut server, root).await;
        assert!(server.outbound_requests.is_empty());
        assert!(server.pending_envelope_requests.is_empty());
    }

    #[tokio::test]
    async fn a_range_batch_asks_for_envelopes_only_where_gloas_overlaps() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 10);
        let first_gloas_slot = 10 * ethlambda_types::beacon::preset::slots_per_epoch();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = PeerId::random();
        server
            .connected_peers
            .insert(peer, ConnectionDirection::Outbound);

        server.range_sync_state = Some(crate::RangeSyncState::new(0..100_000, peer, 99_999));

        assert!(!request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);
        assert!(server.outbound_requests.is_empty());
        // Pre-gloas pacing is unchanged: the next batch is not held back.
        let state = server.range_sync_state.as_ref().unwrap();
        assert!(!state.envelopes_pending);
        assert!(state.next_batch(&[]).is_some());

        // The span is clamped to what the peer will answer for.
        assert!(
            request_beacon_envelopes_by_range(&mut server, peer, first_gloas_slot, 1_000).await
        );
        let (id, kind) = server.outbound_requests.iter().next().unwrap();
        assert_eq!(
            id.protocol,
            ReqRespProtocol::ExecutionPayloadEnvelopesByRange
        );
        assert!(matches!(
            kind,
            PendingRequestKind::EnvelopeRange { start_slot, end_slot, .. }
                if *start_slot == first_gloas_slot
                    && *end_slot == first_gloas_slot + MAX_REQUEST_PAYLOADS - 1
        ));
        // A gloas span holds the next batch back until its answer is delivered.
        let state = server.range_sync_state.as_mut().unwrap();
        assert!(state.envelopes_pending);
        assert!(state.next_batch(&[]).is_none());
        state.envelopes_pending = false;
        assert!(state.next_batch(&[]).is_some());
    }

    /// Finding: an envelope request, or the check after its answer, that
    /// outlived its range session released whatever session was running
    /// then, so a later session's next batch could go before that session's
    /// own envelopes were forwarded.
    #[tokio::test]
    async fn an_envelope_release_opens_only_its_own_sessions_gate() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = PeerId::random();
        server
            .connected_peers
            .insert(peer, ConnectionDirection::Outbound);
        let new_session = |server: &mut P2PServer| {
            server.range_sync_state = Some(crate::RangeSyncState::new(0..100_000, peer, 99_999));
            server.range_sync_state.as_ref().unwrap().id
        };

        // A session asks for a batch's envelopes, then ends without purging
        // the request (it ran out of range or of peers).
        let ended = new_session(&mut server);
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 0, 64).await);
        let (_, kind) = server.outbound_requests.iter().next().unwrap();
        assert!(matches!(
            kind,
            PendingRequestKind::EnvelopeRange { session, .. } if *session == Some(ended)
        ));
        server.range_sync_state = None;

        // A later session waits on envelopes of its own.
        let running = new_session(&mut server);
        assert!(request_beacon_envelopes_by_range(&mut server, peer, 64, 64).await);
        assert!(server.range_sync_state.as_ref().unwrap().envelopes_pending);

        // The ended session's answer, failure or check releases nothing.
        assert!(!take_envelope_gate(&mut server, Some(ended)));
        assert!(!take_envelope_gate(&mut server, None));
        assert!(server.range_sync_state.as_ref().unwrap().envelopes_pending);
        // Its own does.
        assert!(take_envelope_gate(&mut server, Some(running)));
        assert!(!server.range_sync_state.as_ref().unwrap().envelopes_pending);
    }

    /// The release runs the completion callback even with nothing to forward,
    /// or no chain to forward to, so range sync cannot wait forever.
    #[tokio::test]
    async fn the_range_release_fires_when_there_is_nothing_to_forward() {
        use crate::beacon::envelope_checks::tests::Recorder;

        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let callback = |tx: tokio::sync::mpsc::UnboundedSender<()>| -> envelope_checks::Done {
            Box::new(move || {
                let _ = tx.send(());
            })
        };

        // No chain actor.
        envelope_checks::check_and_forward_then(
            &server,
            vec![envelope_for(7, H256::repeat_byte(1))],
            Some(callback(done_tx.clone())),
        );
        assert_eq!(done_rx.recv().await, Some(()));

        // An empty answer.
        let (sender, _received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(Recorder(sender)));
        envelope_checks::check_and_forward_then(&server, Vec::new(), Some(callback(done_tx)));
        assert_eq!(done_rx.recv().await, Some(()));
    }

    fn pending_lookup(server: &mut P2PServer, root: H256, attempts: u32) {
        server.pending_envelope_requests.insert(
            root,
            PendingRequest {
                attempts,
                failed_peers: HashSet::new(),
                in_flight: None,
                busy_retries: 0,
            },
        );
    }

    /// An empty or non-matching by-root answer spends an attempt and schedules
    /// a retry after the first rung of the backoff; a good one retires the
    /// lookup and is forwarded.
    #[tokio::test]
    async fn a_by_root_answer_without_the_envelope_schedules_a_retry() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let root = H256::repeat_byte(4);
        let peer = PeerId::random();
        pending_lookup(&mut server, root, 1);

        let empty = settle_by_root_answer(&mut server, peer, root, Vec::new());
        assert_eq!(
            empty,
            ByRootAnswer::Failed(FailedAttempt::Retry(Duration::from_millis(
                INITIAL_BACKOFF_MS
            )))
        );
        assert_eq!(server.pending_envelope_requests[&root].attempts, 2);
        assert!(
            server.pending_envelope_requests[&root]
                .failed_peers
                .contains(&peer)
        );

        // An envelope for another root is as good as none.
        let wrong = settle_by_root_answer(
            &mut server,
            peer,
            root,
            vec![envelope_for(9, H256::repeat_byte(5))],
        );
        assert!(matches!(
            wrong,
            ByRootAnswer::Failed(FailedAttempt::Retry(_))
        ));

        let good = settle_by_root_answer(&mut server, peer, root, vec![envelope_for(9, root)]);
        assert_eq!(good, ByRootAnswer::Forward(vec![envelope_for(9, root)]));
        assert!(server.pending_envelope_requests.is_empty());
    }

    /// A by-root answer that repeats the envelope it was asked for, or adds
    /// one nobody asked for, is refused whole: an attempt spent on its
    /// sender, and nothing forwarded, though the envelope asked for is in it.
    #[tokio::test]
    async fn a_by_root_answer_with_more_than_was_asked_is_refused() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let root = H256::repeat_byte(4);
        let other = H256::repeat_byte(5);
        let peer = PeerId::random();
        pending_lookup(&mut server, root, 1);

        for answer in [
            vec![envelope_for(9, root), envelope_for(9, root)],
            vec![envelope_for(9, root), envelope_for(8, other)],
            vec![envelope_for(8, other), envelope_for(9, root)],
        ] {
            let refused = settle_by_root_answer(&mut server, peer, root, answer);
            assert!(
                matches!(refused, ByRootAnswer::Failed(FailedAttempt::Retry(_))),
                "{refused:?}"
            );
        }
        let pending = &server.pending_envelope_requests[&root];
        assert_eq!(pending.attempts, 4);
        assert!(pending.failed_peers.contains(&peer));

        // The envelope alone still answers the lookup.
        let taken = settle_by_root_answer(&mut server, peer, root, vec![envelope_for(9, root)]);
        assert_eq!(taken, ByRootAnswer::Forward(vec![envelope_for(9, root)]));
        assert!(server.pending_envelope_requests.is_empty());
    }

    fn refused(reason: &str) -> Result<(), String> {
        Err(reason.to_owned())
    }

    /// A by-root answer carries at most one envelope per root asked, each of
    /// a block asked for, and no block's envelope twice.
    #[test]
    fn a_by_root_answer_names_each_requested_block_once() {
        let [one, two, three] = [4, 5, 6].map(H256::repeat_byte);
        let check = |answered: &[H256], requested: &[H256]| {
            let envelopes: Vec<_> = answered.iter().map(|&root| envelope_for(9, root)).collect();
            check_envelope_root_answer(&envelopes, requested)
        };
        assert_eq!(check(&[], &[one]), Ok(()));
        assert_eq!(check(&[one], &[one]), Ok(()));
        assert_eq!(check(&[two, one], &[one, two]), Ok(()));
        assert_eq!(check(&[two], &[one, two]), Ok(()));

        let over = refused("2 items, more than the 1 the request allows");
        assert_eq!(check(&[one, one], &[one]), over);
        assert_eq!(check(&[one, two], &[one]), over);
        let twice = refused(&format!("two envelopes for block {one}"));
        assert_eq!(check(&[one, one], &[one, two]), twice);
        let unasked = refused(&format!("block {three} was not asked for"));
        assert_eq!(check(&[three], &[one]), unasked);
        assert_eq!(check(&[one, three], &[one, two]), unasked);
    }

    /// The root [`range_answer`] gives the block of `slot`: another one for each
    /// slot of any 256 in a row.
    fn block_at(slot: u64) -> H256 {
        H256::repeat_byte(slot as u8)
    }

    /// The envelopes of a range answer at `slots`, in the order given.
    fn range_answer(slots: &[u64]) -> Vec<SignedExecutionPayloadEnvelope> {
        slots
            .iter()
            .map(|&slot| envelope_for(slot, block_at(slot)))
            .collect()
    }

    /// A range answer carries at most one envelope per slot asked, each at a
    /// slot asked for, in strictly ascending slot order. A slot with no
    /// payload is no fault.
    #[test]
    fn a_range_answer_is_bounded_and_strictly_ascending() {
        let check = |slots: &[u64], start, end| {
            check_envelope_range_answer(&range_answer(slots), start, end)
        };
        assert_eq!(check(&[], 20, 21), Ok(()));
        assert_eq!(check(&[20, 21], 20, 21), Ok(()));
        assert_eq!(check(&[20, 23], 20, 23), Ok(()));

        assert_eq!(
            check(&[20, 21, 22], 20, 21),
            refused("3 items, more than the 2 the request allows")
        );
        assert_eq!(
            check(&[21, 20], 20, 21),
            refused("slot 20 follows slot 21"),
            "an answer out of order is refused, not sorted"
        );
        assert_eq!(check(&[20, 20], 20, 21), refused("slot 20 follows slot 20"));
        assert_eq!(
            check(&[20, 22, 21], 20, 23),
            refused("slot 21 follows slot 22")
        );
        // However wide the span, no answer passes the protocol's ceiling.
        let over: Vec<u64> = (0..=MAX_REQUEST_PAYLOADS).collect();
        let most = MAX_REQUEST_PAYLOADS;
        assert_eq!(
            check(&over, 0, u64::MAX),
            refused(&format!(
                "{} items, more than the {most} the request allows",
                most + 1
            ))
        );
    }

    /// A block has one envelope, so a range answer that names one block at two
    /// slots is refused, however far apart they are.
    #[test]
    fn a_range_answer_names_each_block_at_one_slot() {
        let [one, two, three] = [4, 5, 6].map(H256::repeat_byte);
        let check = |answered: &[(u64, H256)]| {
            let envelopes: Vec<_> = answered
                .iter()
                .map(|&(slot, root)| envelope_for(slot, root))
                .collect();
            check_envelope_range_answer(&envelopes, 20, 23)
        };
        let twice = refused(&format!("two envelopes for block {one}"));
        assert_eq!(check(&[(20, one), (21, two), (23, three)]), Ok(()));
        assert_eq!(check(&[(20, one), (21, one)]), twice);
        assert_eq!(check(&[(20, one), (21, two), (23, one)]), twice);
    }

    /// An envelope outside the span fails the answer. Both ends of the span
    /// are in it, a span ending at `u64::MAX` included.
    #[test]
    fn a_range_answer_is_held_to_the_slots_asked_for() {
        let check = |slots: &[u64], start, end| {
            check_envelope_range_answer(&range_answer(slots), start, end)
        };
        assert_eq!(
            check(&[19, 21], 20, 22),
            refused("slot 19 was not asked for")
        );
        assert_eq!(
            check(&[20, 23], 20, 22),
            refused("slot 23 was not asked for")
        );
        assert_eq!(check(&[20, 22], 20, 22), Ok(()));

        let top = u64::MAX;
        assert_eq!(check(&[top - 1, top], top - 1, top), Ok(()));
        assert_eq!(check(&[top], top, top), Ok(()));
        assert_eq!(
            check(&[top - 2, top], top - 1, top),
            refused(&format!("slot {} was not asked for", top - 2))
        );
        assert_eq!(
            check(&[0], top - 1, top),
            refused("slot 0 was not asked for"),
            "the span does not wrap"
        );
    }

    /// A range answer the request does not allow is taken by nobody: none of
    /// it reaches the chain actor, though envelopes asked for are in it, and
    /// range sync goes on as after an empty answer, with nothing more asked
    /// of the peer for the span. The same envelopes in bounds are forwarded,
    /// and hold range sync until they are.
    #[tokio::test]
    async fn a_refused_range_answer_forwards_nothing_and_releases_range_sync() {
        use crate::beacon::envelope_checks::tests::{Recorder, Seen};

        let context = crate::req_resp::handlers::tests::elsewhere().await;
        for (slots, taken) in [
            (&[21, 20][..], false),
            (&[20, 20], false),
            (&[19, 20], false),
            (&[20, 21, 22], false),
            (&[20, 21], true),
        ] {
            let (mut server, peer) = gloas_server_with_a_peer().await;
            let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
            server.blockchain = Some(Arc::new(Recorder(sender)));
            let session = start_session(&mut server, peer, 20..22);
            server.range_sync_state.as_mut().unwrap().envelopes_pending = true;
            // Nothing is left to ask for once the envelopes are in, so only
            // the gate is observed.
            server.range_sync_state.as_mut().unwrap().current_range = 22..22;
            let span = EnvelopeSpan {
                start_slot: 20,
                end_slot: 21,
                follow_ups_until: Instant::now() + ENVELOPE_FOLLOW_UP_WINDOW,
            };

            handle_envelopes_by_range_response(
                &mut server,
                peer,
                span,
                Some(session),
                range_answer(slots),
                &context.context(),
            )
            .await;

            let held = server.range_sync_state.as_ref().unwrap().envelopes_pending;
            assert_eq!(held, taken, "{slots:?}");
            assert!(server.outbound_requests.is_empty(), "{slots:?}");
            // The last sender goes with the server: what is left in the
            // channel after that is all the chain actor was sent.
            if taken {
                for slot in [20, 21] {
                    let envelope = Seen::Envelope(block_at(slot), slot);
                    assert_eq!(received.recv().await, Some(envelope));
                }
            }
            drop(server);
            assert_eq!(received.recv().await, None, "{slots:?}");
        }
    }

    #[tokio::test]
    async fn a_by_root_lookup_gives_up_when_the_ladder_is_spent() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let root = H256::repeat_byte(4);
        pending_lookup(&mut server, root, MAX_FETCH_RETRIES);

        let outcome = fail_envelope_attempt(&mut server, root, PeerId::random());

        assert_eq!(outcome, FailedAttempt::GaveUp);
        assert!(server.pending_envelope_requests.is_empty());
        // A late failure for a retired lookup is ignored.
        assert_eq!(
            fail_envelope_attempt(&mut server, root, PeerId::random()),
            FailedAttempt::Stale
        );
    }

    /// The range answer reaches the chain actor after the blocks the batch
    /// handed it, and in slot order, the order the peer must list them in.
    #[tokio::test]
    async fn range_envelopes_are_forwarded_after_the_batch_blocks_in_slot_order() {
        use crate::beacon::envelope_checks::tests::{Recorder, Seen};

        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        let chain = Arc::new(Recorder(sender));
        server.blockchain = Some(chain.clone());

        // What `handle_beacon_blocks_by_range_response` does before it asks
        // for the span's envelopes.
        for slot in [20, 21] {
            let _ = ethlambda_network_api::P2PToBlockChain::new_block(
                chain.as_ref(),
                fulu_block_at(slot),
                BlockSource::Sync,
                BlockArrival::now(),
                ethlambda_network_api::BlockAnnouncement::Silent,
            );
        }
        // The handler's own steps, less the actor `Context` it also needs for
        // the release message: judge the answer, then check and forward it
        // with a completion callback.
        let answer = range_answer(&[20, 21]);
        assert_eq!(check_envelope_range_answer(&answer, 20, 21), Ok(()));
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        envelope_checks::check_and_forward_then(
            &server,
            answer,
            Some(Box::new(move || {
                let _ = done_tx.send(());
            })),
        );

        assert_eq!(received.recv().await, Some(Seen::Block(20)));
        assert_eq!(received.recv().await, Some(Seen::Block(21)));
        for slot in [20, 21] {
            let envelope = Seen::Envelope(block_at(slot), slot);
            assert_eq!(received.recv().await, Some(envelope));
        }
        // The release comes only after the last envelope was sent.
        assert_eq!(done_rx.recv().await, Some(()));
    }
}
