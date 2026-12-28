//! The gloas execution payload envelope protocols
//! (`execution_payload_envelopes_by_range/1` and `_by_root/1`): the server side,
//! answering peers out of `Table::ExecutionPayloadEnvelopes`, and out of
//! `Table::BlindedPayloadEnvelopes` with the execution client's help.

use std::collections::{HashSet, VecDeque};

use ethlambda_engine::EngineClient;
use ethlambda_engine::bodies::{MAX_PAYLOAD_BODIES_PER_REQUEST, PAYLOAD_BODIES_BATCH_BYTES};
use ethlambda_storage::{
    CanonicalEnvelopes, EnvelopeRow, EnvelopesOfBlocks, Store, StoredEnvelope,
};
use ethlambda_types::beacon::blinded_envelope::BlindedEnvelope;
use ethlambda_types::primitives::H256;
use libp2p::PeerId;
use libp2p::request_response::ResponseChannel;
use libssz::SszEncode as _;
use tracing::{debug, error, trace, warn};

use super::encoding::MAX_PAYLOAD_SIZE;
use super::handlers::{beacon_block_store_or_refuse, refuse, respond};
use super::messages::ResponseCode;
use super::{Response, ResponsePayload};
use crate::P2PServer;
use crate::beacon::encoding::{fits_one_chunk, read_next_stored_envelope};
use crate::beacon::messages::ExecutionPayloadEnvelopesByRangeRequest;
use crate::beacon::protocols::MAX_REQUEST_PAYLOADS;

/// How many bytes of envelopes one `ExecutionPayloadEnvelopesByRange` answer
/// sends before it stops, counted as SSZ, before compression.
///
/// `MAX_REQUEST_PAYLOADS` bounds an answer by count alone, and an execution
/// block may be 8 MiB of RLP (EIP-7934), so a full window can be over a
/// gigabyte. The requester's whole exchange has the request-response layer's
/// timeout to finish in (ten seconds, libp2p's default, which this node does
/// not change), and an answer that does not make it is lost entire, so
/// sending less per answer and being asked again costs a round trip where
/// sending too much costs the answer. "Clients MAY limit the number of
/// payload envelopes in the response."
///
/// The answer stops once this much has gone out, so it overshoots by less
/// than one envelope and always carries the first one, which the
/// specification requires ("Clients MUST respond with at least the first
/// [...] that exists in the range"). The most one answer can send is
/// therefore below `ENVELOPES_BY_RANGE_BYTE_BUDGET + MAX_PAYLOAD_SIZE`.
pub(crate) const ENVELOPES_BY_RANGE_BYTE_BUDGET: usize = 16 * 1024 * 1024;

// The largest envelope a chunk can carry leaves budget for another, so an
// answer that is cut short still carries more than the one it must.
const _: () = assert!(ENVELOPES_BY_RANGE_BYTE_BUDGET > MAX_PAYLOAD_SIZE);

/// How many bytes of envelopes one `ExecutionPayloadEnvelopesByRoot` answer
/// sends before it stops: [`ENVELOPES_BY_RANGE_BYTE_BUDGET`], for the same
/// reasons. A request may name `MAX_REQUEST_PAYLOADS` roots, so by count
/// alone its answer is as large as a range's. The specification allows the
/// cut in the same words, and asks for "at least one payload envelope, if
/// they have it", which stopping only after the budget is spent gives.
pub(crate) const ENVELOPES_BY_ROOT_BYTE_BUDGET: usize = ENVELOPES_BY_RANGE_BYTE_BUDGET;

/// How many bytes of envelopes this node reads out of one answer, to either
/// envelope protocol, before it stops reading.
///
/// The serving budgets bound what this node sends; nothing bounds what a peer
/// sends back but `MAX_REQUEST_PAYLOADS` chunks of `MAX_PAYLOAD_SIZE`, which
/// is over a gigabyte decoded and held until the stream ends, whatever the
/// request asked for. The reader stops at the same 16 MiB the servers do, by
/// the same rule: the envelope that crosses the budget is kept, so the first
/// always is and one answer is under 26 MiB of SSZ. An answer from a node with
/// this serving budget is therefore read whole.
///
/// The budget counts SSZ bytes, and the answer is held decoded, which can be
/// several times larger: an empty transaction is a 4-byte offset in SSZ and a
/// 24-byte `Vec` decoded, so envelopes packed with them hold about six times
/// what was counted.
///
/// A longer answer is cut, not refused, and reads as a short one. By range,
/// the requester asks again for the slots after the last envelope it read
/// ([`ENVELOPE_FOLLOW_UP_WINDOW`](super::envelope_client::ENVELOPE_FOLLOW_UP_WINDOW)).
/// By root this node names one root a request, so one envelope answers it.
pub(crate) const ENVELOPE_RESPONSE_BYTE_BUDGET: usize = ENVELOPES_BY_RANGE_BYTE_BUDGET;

/// An envelope answer that is still in the store, sent under a byte budget.
///
/// The handler decides which envelopes answer the request; the codec then
/// takes them out one at a time as it writes each chunk
/// ([`Self::next_envelope`]). So the answer is never in memory as a whole,
/// the P2P actor reads no envelope, and a peer that stops reading stops the
/// reads too.
///
/// An envelope stored blinded is completed by the execution client on the way
/// out ([`Self::complete_batch`]). These are taken in batches, so what is held
/// then is one batch, bounded by [`PAYLOAD_BODIES_BATCH_BYTES`].
///
/// `I` is where the envelopes come from: [`EnvelopesByRange`] or
/// [`EnvelopesByRoot`]. Each is a [`ResponsePayload`] variant of its own,
/// which only the write side has: an answer read off the wire is the
/// envelopes themselves ([`ResponsePayload::ExecutionPayloadEnvelopes`]).
#[derive(Debug, Clone)]
pub struct EnvelopeAnswer<I> {
    /// The envelopes still to read. `None` once there are no more, or when a
    /// read panicked.
    unread: Option<Unread<I>>,
    /// Completes blinded envelopes; `None` without an execution client, and
    /// once it has failed to answer.
    engine: Option<EngineClient>,
    /// What to do about an envelope whose body cannot be had.
    without_body: WithoutBody,
    /// Read and ready to be sent, in order.
    ready: VecDeque<Ready>,
    /// Whether an envelope has been sent.
    started: bool,
    /// The bytes still to send before the answer stops; zero once it has.
    budget: usize,
}

/// The part of an [`EnvelopeAnswer`] still in the store, which goes to the
/// blocking pool to be read.
#[derive(Debug, Clone)]
struct Unread<I> {
    envelopes: I,
    /// Read past the end of a batch, and next after it.
    held_over: Option<StoredEnvelope>,
    /// Whether a row failed to read, past which nothing is sent.
    failed: bool,
}

/// What one trip to the store reads.
enum Batch {
    Whole(EnvelopeChunk),
    /// Consecutive envelopes stored blinded, with their slots.
    Blinded(Vec<(u64, BlindedEnvelope)>),
}

impl<I> Unread<I>
where
    I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>>,
{
    /// How many envelopes there may still be.
    fn len(&self) -> usize {
        let unread = self.envelopes.size_hint().1.unwrap_or(usize::MAX);
        unread.saturating_add(usize::from(self.held_over.is_some()))
    }

    /// The next envelope, or `None` at the end or once a row fails to read.
    fn next(&mut self) -> Option<StoredEnvelope> {
        if let Some(envelope) = self.held_over.take() {
            return Some(envelope);
        }
        if self.failed {
            return None;
        }
        self.envelopes
            .next()?
            .inspect_err(|err| {
                self.failed = true;
                error!(%err, "Stored execution payload envelope failed to read; ending the answer")
            })
            .ok()
    }

    /// The next envelope, or the next batch of them when they are stored
    /// blinded, for an answer with `budget` bytes left to send.
    fn next_batch(&mut self, budget: usize) -> Option<Batch> {
        let StoredEnvelope { slot, row } = self.next()?;
        let first = match row {
            EnvelopeRow::Full(ssz) => return Some(Batch::Whole(EnvelopeChunk { slot, ssz })),
            EnvelopeRow::Blinded(blinded) => blinded,
        };
        // The rebuilt size is known before the body is asked for, so no more
        // is asked for than the answer may still carry.
        let most = budget.min(PAYLOAD_BODIES_BATCH_BYTES);
        let mut bytes = first.full_ssz_len();
        let mut batch = vec![(slot, *first)];
        while batch.len() < MAX_PAYLOAD_BODIES_PER_REQUEST && bytes < most {
            match self.next() {
                Some(StoredEnvelope {
                    slot,
                    row: EnvelopeRow::Blinded(blinded),
                }) => {
                    bytes = bytes.saturating_add(blinded.full_ssz_len());
                    batch.push((slot, *blinded));
                }
                other => {
                    self.held_over = other;
                    break;
                }
            }
        }
        Some(Batch::Blinded(batch))
    }
}

/// One envelope as it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvelopeChunk {
    /// The slot of the block the envelope fulfills.
    pub slot: u64,
    pub ssz: Vec<u8>,
}

/// An envelope [`EnvelopeAnswer`] has read: to be sent, or known not to be
/// available in full.
#[derive(Debug, Clone)]
enum Ready {
    Whole(EnvelopeChunk),
    BodyMissing { slot: u64 },
}

/// What an answer does about an envelope this node holds and cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WithoutBody {
    /// By root: leave it out, as a root this node holds nothing for is.
    Omit,
    /// By range: stop. Going on past it would read as a slot whose payload is
    /// not on the chain.
    EndAnswer,
}

/// The first envelope of a range is one this node holds and cannot complete:
/// the peer is owed `RESOURCE_UNAVAILABLE`, since an empty answer would say
/// the range has no payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BodiesUnavailable;

/// This node's answer to `ExecutionPayloadEnvelopesByRange`
/// ([`ResponsePayload::ExecutionPayloadEnvelopesByRange`]).
pub type EnvelopesByRange = EnvelopeAnswer<CanonicalEnvelopes>;

/// This node's answer to `ExecutionPayloadEnvelopesByRoot`
/// ([`ResponsePayload::ExecutionPayloadEnvelopesByRoot`]).
pub type EnvelopesByRoot = EnvelopeAnswer<EnvelopesOfBlocks>;

impl<I> EnvelopeAnswer<I>
where
    I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>> + Send + 'static,
{
    fn new(
        envelopes: I,
        engine: Option<EngineClient>,
        without_body: WithoutBody,
        budget: usize,
    ) -> Self {
        Self {
            unread: Some(Unread {
                envelopes,
                held_over: None,
                failed: false,
            }),
            engine,
            without_body,
            ready: VecDeque::new(),
            started: false,
            budget,
        }
    }

    /// How many envelopes the answer may still carry: the blocks left to
    /// read, or none once the byte budget is spent.
    pub(crate) fn remaining(&self) -> usize {
        if self.budget == 0 {
            0
        } else {
            let unread = self.unread.as_ref().map_or(0, Unread::len);
            unread.saturating_add(self.ready.len())
        }
    }

    /// The next envelope to send, or `None` when the answer is over: there
    /// are no more, the byte budget is spent, the store failed, or a range
    /// reached an envelope that cannot be completed.
    ///
    /// Never panics and never fails the stream. A row that cannot be read
    /// ends the answer where it is, so the peer keeps the envelopes already
    /// sent and asks again for the rest, where an aborted stream would cost
    /// it all of them.
    pub(crate) async fn next_envelope(
        &mut self,
    ) -> Result<Option<EnvelopeChunk>, BodiesUnavailable> {
        if self.budget == 0 {
            return Ok(None);
        }
        loop {
            if self.ready.is_empty() {
                self.read_ahead().await;
            }
            let envelope = match self.ready.pop_front() {
                Some(Ready::Whole(envelope)) => envelope,
                Some(Ready::BodyMissing { slot }) => {
                    debug!(
                        slot,
                        "No body to be had for a stored execution payload envelope"
                    );
                    match self.without_body {
                        WithoutBody::Omit => continue,
                        WithoutBody::EndAnswer => {
                            self.budget = 0;
                            return if self.started {
                                Ok(None)
                            } else {
                                Err(BodiesUnavailable)
                            };
                        }
                    }
                }
                None => {
                    self.budget = 0;
                    return Ok(None);
                }
            };
            let size = envelope.ssz.len();
            if !fits_one_chunk(size) {
                warn!(
                    slot = envelope.slot,
                    size, "Skipping oversized execution payload envelope in response"
                );
                continue;
            }
            self.budget = self.budget.saturating_sub(size);
            if self.budget == 0 {
                debug!(
                    last_slot = envelope.slot,
                    left = self.ready.len() + self.unread.as_ref().map_or(0, Unread::len),
                    "Envelope answer stopped at its byte budget"
                );
            }
            self.started = true;
            return Ok(Some(envelope));
        }
    }

    /// Puts the next envelope in `ready`, or the next batch of them when they
    /// are stored blinded. Leaves it empty when the answer has no more.
    async fn read_ahead(&mut self) {
        let Some(unread) = self.unread.take() else {
            return;
        };
        let budget = self.budget;
        let read = read_next_stored_envelope(unread, move |unread| unread.next_batch(budget));
        let Some((unread, batch)) = read.await else {
            return;
        };
        self.unread = Some(unread);
        match batch {
            Batch::Whole(envelope) => self.ready.push_back(Ready::Whole(envelope)),
            Batch::Blinded(batch) => self.complete_batch(batch).await,
        }
    }

    /// Completes a batch of blinded envelopes from the execution client, into
    /// `ready`.
    ///
    /// Runs on the connection's own task, so a slow execution client delays
    /// this answer and nothing else. How many of these calls the node makes at
    /// once, and how long each may take, is
    /// [`EngineClient::rebuild_envelopes_to_serve`]'s to bound. After a call
    /// that failed, the rest of the answer does without.
    async fn complete_batch(&mut self, batch: Vec<(u64, BlindedEnvelope)>) {
        let (slots, blinded): (Vec<_>, Vec<_>) = batch.into_iter().unzip();
        let rebuilt = match &self.engine {
            None => vec![None; slots.len()],
            Some(engine) => match engine.rebuild_envelopes_to_serve(blinded).await {
                Ok(rebuilt) => rebuilt,
                Err(err) => {
                    debug!(%err, "The execution client gave no payload bodies to serve");
                    self.engine = None;
                    vec![None; slots.len()]
                }
            },
        };
        self.ready.extend(
            slots
                .into_iter()
                .zip(rebuilt)
                .map(|(slot, rebuilt)| match rebuilt {
                    Some(envelope) => Ready::Whole(EnvelopeChunk {
                        slot,
                        ssz: envelope.to_ssz(),
                    }),
                    None => Ready::BodyMissing { slot },
                }),
        );
    }
}

/// Answer `execution_payload_envelopes_by_range/1` off the canonical chain.
///
/// The spec makes it equivalent to `BeaconBlocksByRange` v2 with another
/// response type. An empty window is `INVALID_REQUEST` and a `start_slot`
/// below the anchor is `RESOURCE_UNAVAILABLE`, as for blocks. A `count` above
/// `MAX_REQUEST_PAYLOADS` is truncated to it rather than refused, which the
/// specification's "Clients MAY limit the number of payload envelopes in the
/// response" allows; the block handler refuses a `count` past its phase0
/// ceiling instead, because a request that wide is a protocol violation there.
/// The same sentence is what lets the answer stop at
/// [`ENVELOPES_BY_RANGE_BYTE_BUDGET`]. A window before gloas simply holds no
/// envelopes, so it is an empty answer. Which envelopes count as canonical is
/// [`Store::canonical_execution_payload_envelopes`]'s business.
///
/// No envelope is read here: the answer handed to the codec is a plan, and
/// the codec reads each envelope as it writes it ([`EnvelopesByRange`]).
pub(super) async fn handle_execution_payload_envelopes_by_range_request(
    server: &mut P2PServer,
    peer: PeerId,
    request: ExecutionPayloadEnvelopesByRangeRequest,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let answer = match envelopes_by_range(
        &server.store,
        server.engine.clone(),
        request.start_slot,
        request.count,
    ) {
        Ok(answer) => answer,
        Err(refusal) => {
            debug!(
                %peer,
                start_slot = request.start_slot,
                count = request.count,
                reason = refusal.reason(),
                "Refusing an ExecutionPayloadEnvelopesByRange request"
            );
            refuse(server, channel, refusal.code(), refusal.reason());
            return;
        }
    };

    trace!(
        %peer,
        start_slot = request.start_slot,
        count = request.count,
        planned = answer.remaining(),
        "Responding to ExecutionPayloadEnvelopesByRange request"
    );

    respond(
        server,
        channel,
        ResponsePayload::ExecutionPayloadEnvelopesByRange(answer),
    );
}

/// Why an `ExecutionPayloadEnvelopesByRange` request gets an error rather
/// than an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeRefusal {
    /// A `count` of zero asks for nothing.
    EmptyWindow,
    /// The `start_slot` is below the store's anchor block, which this chain
    /// does not reach back past ([`earliest_servable_slot`]).
    BeforeAnchor,
    /// The store failed to plan the answer.
    Storage,
}

impl RangeRefusal {
    fn code(self) -> ResponseCode {
        match self {
            Self::EmptyWindow => ResponseCode::INVALID_REQUEST,
            Self::BeforeAnchor => ResponseCode::RESOURCE_UNAVAILABLE,
            Self::Storage => ResponseCode::SERVER_ERROR,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::EmptyWindow => "invalid ExecutionPayloadEnvelopesByRange request",
            Self::BeforeAnchor => {
                "requested range starts before this node's earliest available slot"
            }
            Self::Storage => "failed to read execution payload envelopes",
        }
    }
}

/// The answer to `ExecutionPayloadEnvelopesByRange`: the canonical envelopes
/// in `[start_slot, start_slot + count)`, truncated to `MAX_REQUEST_PAYLOADS`
/// slots, and cut off once [`ENVELOPES_BY_RANGE_BYTE_BUDGET`] has been sent.
fn envelopes_by_range(
    store: &Store,
    engine: Option<EngineClient>,
    start_slot: u64,
    count: u64,
) -> Result<EnvelopesByRange, RangeRefusal> {
    envelopes_by_range_within(
        store,
        engine,
        start_slot,
        count,
        ENVELOPES_BY_RANGE_BYTE_BUDGET,
    )
}

/// [`envelopes_by_range`] under a byte budget of the caller's choosing.
fn envelopes_by_range_within(
    store: &Store,
    engine: Option<EngineClient>,
    start_slot: u64,
    count: u64,
    budget: usize,
) -> Result<EnvelopesByRange, RangeRefusal> {
    let Some(last_offset) = count.min(MAX_REQUEST_PAYLOADS).checked_sub(1) else {
        return Err(RangeRefusal::EmptyWindow);
    };
    if start_slot < earliest_servable_slot(store) {
        return Err(RangeRefusal::BeforeAnchor);
    }
    // A window running past `u64::MAX` is attacker-supplied, and ends there.
    let end_slot = start_slot.saturating_add(last_offset);
    let envelopes = store
        .canonical_execution_payload_envelopes(start_slot, end_slot)
        .map_err(|err| {
            warn!(
                start_slot,
                end_slot,
                %err,
                "Failed to plan execution payload envelopes by slot range"
            );
            RangeRefusal::Storage
        })?;
    Ok(EnvelopeAnswer::new(
        envelopes,
        engine,
        WithoutBody::EndAnswer,
        budget,
    ))
}

/// The lowest slot an `ExecutionPayloadEnvelopesByRange` window may start at:
/// the earliest slot the canonical index names, which is the anchor block's,
/// as for `BeaconBlocksByRange`.
///
/// Not [`Store::anchor_slot`], the checkpoint state's slot: when that slot was
/// empty the anchor block, and its envelope, sit below it, and a window
/// starting there can be served. Never above the anchor slot either: an index
/// with no row yet, or a read that failed, leaves the anchor slot.
fn earliest_servable_slot(store: &Store) -> u64 {
    let anchor_slot = store.anchor_slot();
    match store.earliest_canonical_block_slot() {
        Ok(earliest) => earliest.map_or(anchor_slot, |slot| slot.min(anchor_slot)),
        Err(err) => {
            warn!(
                ?err,
                anchor_slot, "Failed to read the earliest canonical block slot"
            );
            anchor_slot
        }
    }
}

/// Answer `execution_payload_envelopes_by_root/1` with whichever of the named
/// envelopes this node holds.
///
/// The counterpart of [`handle_beacon_blocks_by_root_request`]: a root with no
/// stored envelope is left out rather than answered with an error, as is one
/// whose payload body the execution client no longer gives, and the
/// answer follows the order asked in. Roots past `MAX_REQUEST_PAYLOADS` are
/// ignored (the wire list type already bounds a decoded request to it).
///
/// As for a range, no envelope is read here, and the answer stops at a byte
/// budget ([`ENVELOPES_BY_ROOT_BYTE_BUDGET`]): the codec reads each envelope
/// as it writes it ([`EnvelopesByRoot`]).
pub(super) async fn handle_execution_payload_envelopes_by_root_request(
    server: &mut P2PServer,
    peer: PeerId,
    roots: Vec<H256>,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let requested = roots.len();
    let answer = match envelopes_by_root(&server.store, server.engine.clone(), &roots) {
        Ok(answer) => answer,
        Err(err) => {
            warn!(
                %peer,
                requested,
                %err,
                "Failed to plan execution payload envelopes by root"
            );
            let reason = "failed to read execution payload envelopes";
            refuse(server, channel, ResponseCode::SERVER_ERROR, reason);
            return;
        }
    };

    trace!(
        %peer,
        requested,
        planned = answer.remaining(),
        "Responding to ExecutionPayloadEnvelopesByRoot request"
    );

    respond(
        server,
        channel,
        ResponsePayload::ExecutionPayloadEnvelopesByRoot(answer),
    );
}

/// The answer to `ExecutionPayloadEnvelopesByRoot`: the held envelopes among
/// `roots`, in the order asked, each once, looking at no more than
/// `MAX_REQUEST_PAYLOADS` roots, and cut off once
/// [`ENVELOPES_BY_ROOT_BYTE_BUDGET`] has been sent.
fn envelopes_by_root(
    store: &Store,
    engine: Option<EngineClient>,
    roots: &[H256],
) -> Result<EnvelopesByRoot, ethlambda_storage::Error> {
    envelopes_by_root_within(store, engine, roots, ENVELOPES_BY_ROOT_BYTE_BUDGET)
}

/// [`envelopes_by_root`] under a byte budget of the caller's choosing.
///
/// A root named again is answered once, at its first place. The answer is
/// "a list [...] whose length is less than or equal to the number of
/// requested" envelopes either way, and sending a block's envelope once per
/// mention would let one stored envelope fill a whole answer.
fn envelopes_by_root_within(
    store: &Store,
    engine: Option<EngineClient>,
    roots: &[H256],
    budget: usize,
) -> Result<EnvelopesByRoot, ethlambda_storage::Error> {
    let mut named = HashSet::new();
    let roots = roots
        .iter()
        .take(MAX_REQUEST_PAYLOADS as usize)
        .filter(|root| named.insert(**root))
        .copied();
    let envelopes = store.execution_payload_envelopes_of(roots)?;
    Ok(EnvelopeAnswer::new(
        envelopes,
        engine,
        WithoutBody::Omit,
        budget,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::BeaconContext;
    use crate::beacon::encoding::test_support;
    use crate::beacon::protocols::{
        EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1, EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
    };
    use crate::req_resp::Codec;
    use ethlambda_storage::{ForkCheckpoints, StorageBackend, Table, backend::InMemoryBackend};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
    use ethlambda_types::beacon::fork_choice::PayloadStatus;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::checkpoint::Checkpoint;
    use futures::io::Cursor;
    use libp2p::StreamProtocol;
    use libp2p::request_response::Codec as _;
    use libssz::SszDecode as _;
    use std::sync::Arc;

    /// A gloas block whose bid builds on the payload `parent_block_hash`.
    fn gloas_block(slot: u64, parent_root: H256, parent_block_hash: H256) -> SignedBeaconBlock {
        let mut block = gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        };
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash = parent_block_hash;
        SignedBeaconBlock::Gloas(block)
    }

    fn beacon_store() -> Store {
        beacon_store_on(Arc::new(InMemoryBackend::new()), 0)
    }

    /// Mainnet's configuration with gloas starting at `epoch` instead of
    /// mainnet's own. Nothing is served from before the fork.
    fn gloas_config_from(epoch: u64) -> Config {
        Config {
            gloas_fork_epoch: epoch,
            ..Config::mainnet()
        }
    }

    /// A store on `backend`, on a chain that is gloas from genesis, whose
    /// anchor block, of root zero, is at `anchor_slot`.
    fn beacon_store_on(backend: Arc<InMemoryBackend>, anchor_slot: u64) -> Store {
        beacon_store_with(backend, gloas_config_from(0), anchor_slot)
    }

    /// [`beacon_store_on`] under a configuration of the caller's choosing.
    fn beacon_store_with(backend: Arc<InMemoryBackend>, config: Config, anchor_slot: u64) -> Store {
        let mut store = Store::init_beacon(
            backend,
            0,
            config,
            H256::ZERO,
            Checkpoint::default(),
            anchor_slot,
        );
        let anchor = gloas_block(anchor_slot, H256::ZERO, H256::ZERO);
        store
            .insert_signed_block(H256::ZERO, anchor)
            .expect("insert anchor");
        store
    }

    /// The next envelope of an answer that has no blinded envelope to
    /// complete. Run on a thread of its own, for the callers that are in a
    /// runtime already.
    fn next<I>(answer: &mut EnvelopeAnswer<I>) -> Option<EnvelopeChunk>
    where
        I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>> + Send + 'static,
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        std::thread::scope(|scope| {
            scope
                .spawn(|| runtime.block_on(answer.next_envelope()))
                .join()
                .expect("the read does not panic")
                .expect("no envelope lacks a body")
        })
    }

    /// Every envelope `answer` sends, decoded, in the order sent.
    fn drain<I>(mut answer: EnvelopeAnswer<I>) -> Vec<gloas::SignedExecutionPayloadEnvelope>
    where
        I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>> + Send + 'static,
    {
        let mut sent = Vec::new();
        while let Some(stored) = next(&mut answer) {
            let envelope = gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(&stored.ssz)
                .expect("a served envelope decodes");
            assert_eq!(stored.slot, envelope.message.payload.slot_number);
            sent.push(envelope);
        }
        sent
    }

    /// What `ExecutionPayloadEnvelopesByRoot` sends for `roots`.
    fn by_root(store: &Store, roots: &[H256]) -> Vec<gloas::SignedExecutionPayloadEnvelope> {
        drain(envelopes_by_root(store, None, roots).expect("plan"))
    }

    /// What `ExecutionPayloadEnvelopesByRange` sends for the window.
    fn served(
        store: &Store,
        start_slot: u64,
        count: u64,
    ) -> Vec<gloas::SignedExecutionPayloadEnvelope> {
        drain(envelopes_by_range(store, None, start_slot, count).expect("answered"))
    }

    /// The same, under a byte budget of `budget`.
    fn served_within(
        store: &Store,
        start_slot: u64,
        count: u64,
        budget: usize,
    ) -> Vec<gloas::SignedExecutionPayloadEnvelope> {
        drain(envelopes_by_range_within(store, None, start_slot, count, budget).expect("answered"))
    }

    /// Canonical slots `first..first + total` above `parent`, every payload
    /// revealed and built on by the next block. Returns the envelopes; the
    /// head's is served because the head is FULL.
    fn extend_with_full_slots(
        store: &mut Store,
        mut parent: H256,
        first: u64,
        total: u64,
    ) -> Vec<gloas::SignedExecutionPayloadEnvelope> {
        // A payload hash per slot, distinct from the anchor's zero.
        let payload_hash = |slot: u64| {
            let mut bytes = [0u8; 32];
            bytes[24..].copy_from_slice(&(slot + 1).to_be_bytes());
            H256::from_slice(&bytes)
        };
        let mut envelopes = Vec::new();
        for slot in first..first + total {
            let builds_on = if slot == first {
                H256::ZERO
            } else {
                payload_hash(slot - 1)
            };
            parent = extend_chain(store, gloas_block(slot, parent, builds_on));
            envelopes.push(reveal(store, slot, parent, payload_hash(slot)));
        }
        envelopes
    }

    /// Inserts `block` and moves the head to it; returns its root.
    fn extend_chain(store: &mut Store, block: SignedBeaconBlock) -> H256 {
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).expect("insert");
        store.set_head_payload_status(root, PayloadStatus::Full);
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("advance head");
        root
    }

    fn reveal(
        store: &mut Store,
        slot: u64,
        root: H256,
        hash: H256,
    ) -> gloas::SignedExecutionPayloadEnvelope {
        let envelope = test_support::envelope(root, slot, hash);
        store.insert_verified_payload(slot, &envelope);
        envelope
    }

    fn hash(byte: u8) -> H256 {
        H256::repeat_byte(byte)
    }

    /// Canonical slots 1 to 3, every payload revealed and built on, plus a
    /// sibling of slot 2 with its own envelope. Returns the three canonical
    /// envelopes.
    fn chain_with_every_payload_built_on() -> (Store, Vec<gloas::SignedExecutionPayloadEnvelope>) {
        let mut store = beacon_store();
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        let root_2 = extend_chain(&mut store, gloas_block(2, root_1, hash(1)));
        let root_3 = extend_chain(&mut store, gloas_block(3, root_2, hash(2)));
        // A fork at slot 2 that the head does not descend from.
        let sibling = gloas_block(2, root_1, hash(9));
        let sibling_root = sibling.message_hash_tree_root();
        store
            .insert_signed_block(sibling_root, sibling)
            .expect("insert");
        reveal(&mut store, 2, sibling_root, hash(0x99));
        let envelopes = vec![
            reveal(&mut store, 1, root_1, hash(1)),
            reveal(&mut store, 2, root_2, hash(2)),
            reveal(&mut store, 3, root_3, hash(3)),
        ];
        (store, envelopes)
    }

    #[test]
    fn by_range_serves_only_canonical_envelopes_in_slot_order() {
        let (store, envelopes) = chain_with_every_payload_built_on();

        assert_eq!(served(&store, 1, 3), envelopes);
        assert_eq!(served(&store, 2, 1), envelopes[1..2]);
    }

    #[test]
    fn by_range_omits_a_payload_the_next_block_does_not_build_on() {
        let mut store = beacon_store();
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        // Slot 2 builds on slot 1's empty branch, not on the payload revealed.
        let root_2 = extend_chain(&mut store, gloas_block(2, root_1, hash(0)));
        reveal(&mut store, 1, root_1, hash(1));
        let head_envelope = reveal(&mut store, 2, root_2, hash(2));

        assert_eq!(served(&store, 1, 2), vec![head_envelope]);
    }

    #[test]
    fn by_range_judges_the_last_block_of_a_window_by_its_successor_past_the_window() {
        let mut store = beacon_store();
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        // Slot 3 follows an empty slot 2 and builds on slot 1's payload.
        extend_chain(&mut store, gloas_block(3, root_1, hash(1)));
        let envelope = reveal(&mut store, 1, root_1, hash(1));

        assert_eq!(served(&store, 1, 1), vec![envelope]);
    }

    /// A phase0 block, standing in for any block before gloas.
    fn pre_gloas_block(slot: u64, parent_root: H256) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::phase0;

        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: H256::ZERO,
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

    #[test]
    fn by_range_caps_the_window_at_max_request_payloads() {
        let mut store = beacon_store();
        let total = MAX_REQUEST_PAYLOADS + 2;
        let payload_hash = |slot: u64| H256::repeat_byte(slot as u8);
        let mut parent = H256::ZERO;
        for slot in 1..=total {
            // Each block builds on the previous slot's payload, so every
            // envelope is on the chain and only the cap can cut the answer.
            let block = gloas_block(slot, parent, payload_hash(slot - 1));
            parent = extend_chain(&mut store, block);
            reveal(&mut store, slot, parent, payload_hash(slot));
        }

        let capped = served(&store, 1, total);

        assert_eq!(capped.len() as u64, MAX_REQUEST_PAYLOADS);
        let last_slot = capped
            .last()
            .expect("non-empty")
            .message
            .payload
            .slot_number;
        assert_eq!(last_slot, MAX_REQUEST_PAYLOADS);
        // A count past the cap is cut to it, not refused.
        assert_eq!(served(&store, 1, u64::MAX), capped);
    }

    #[test]
    fn by_range_answers_empty_for_a_pre_gloas_window_that_has_blocks() {
        // Gloas from epoch 1: slots 1 and 2 are before the fork.
        let first_gloas = preset::slots_per_epoch();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_with(backend, gloas_config_from(1), 0);
        let root_1 = extend_chain(&mut store, pre_gloas_block(1, H256::ZERO));
        let root_2 = extend_chain(&mut store, pre_gloas_block(2, root_1));
        let root_3 = extend_chain(&mut store, gloas_block(first_gloas, root_2, hash(0)));
        let envelope = reveal(&mut store, first_gloas, root_3, hash(3));

        assert!(served(&store, 1, 2).is_empty());
        assert!(served(&store, 1, first_gloas - 1).is_empty());
        assert_eq!(served(&store, 1, first_gloas), vec![envelope]);
    }

    /// A chain that never schedules gloas answers every window empty,
    /// whatever its store holds.
    #[test]
    fn by_range_answers_empty_where_gloas_is_not_scheduled() {
        let backend = Arc::new(InMemoryBackend::new());
        let config = gloas_config_from(ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH);
        let mut store = beacon_store_with(backend, config, 0);
        let root_1 = extend_chain(&mut store, pre_gloas_block(1, H256::ZERO));
        extend_chain(&mut store, pre_gloas_block(2, root_1));

        assert!(served(&store, 0, MAX_REQUEST_PAYLOADS).is_empty());
        let answer = envelopes_by_range(&store, None, 0, MAX_REQUEST_PAYLOADS).expect("answered");
        assert_eq!(answer.remaining(), 0);
    }

    #[test]
    fn by_range_answers_empty_for_an_overflowing_window() {
        let (store, _) = chain_with_every_payload_built_on();

        assert!(served(&store, u64::MAX, 5).is_empty());
        assert!(served(&store, u64::MAX - 2, 5).is_empty());
    }

    /// A window whose `start_slot + count` is past `u64::MAX` ends there: the
    /// slots it names up to that one, itself included, are served.
    #[test]
    fn by_range_serves_a_window_running_past_the_last_slot_up_to_it() {
        let top = u64::MAX;
        let mut store = beacon_store_on(Arc::new(InMemoryBackend::new()), top - 2);
        let below = extend_chain(&mut store, gloas_block(top - 1, H256::ZERO, hash(0)));
        let head = extend_chain(&mut store, gloas_block(top, below, hash(1)));
        let envelopes = vec![
            reveal(&mut store, top - 1, below, hash(1)),
            reveal(&mut store, top, head, hash(2)),
        ];

        assert_eq!(served(&store, top - 1, 5), envelopes);
        assert_eq!(served(&store, top - 2, MAX_REQUEST_PAYLOADS), envelopes);
        assert_eq!(served(&store, top, u64::MAX), envelopes[1..]);
    }

    #[test]
    fn by_range_refuses_a_start_below_the_anchor_and_an_empty_window() {
        let store = beacon_store_on(Arc::new(InMemoryBackend::new()), 10);

        let refusal = |start_slot, count| envelopes_by_range(&store, None, start_slot, count).err();
        assert_eq!(refusal(9, 1), Some(RangeRefusal::BeforeAnchor));
        assert_eq!(refusal(10, 1), None);
        // An empty window is refused wherever it starts.
        assert_eq!(refusal(10, 0), Some(RangeRefusal::EmptyWindow));
        assert_eq!(refusal(9, 0), Some(RangeRefusal::EmptyWindow));
        assert_eq!(
            RangeRefusal::BeforeAnchor.code(),
            ResponseCode::RESOURCE_UNAVAILABLE
        );
        assert_eq!(
            RangeRefusal::EmptyWindow.code(),
            ResponseCode::INVALID_REQUEST
        );
        assert_eq!(RangeRefusal::Storage.code(), ResponseCode::SERVER_ERROR);
    }

    /// Checkpoint sync to an epoch whose first slot was empty: the anchor
    /// state is at slot 3200, and its block, with its envelope, at 3199. A
    /// window starting at the anchor block is served, as `BeaconBlocksByRange`
    /// serves it; one starting below that block is refused.
    #[test]
    fn by_range_serves_from_an_anchor_block_below_the_anchor_slot() {
        let block = gloas_block(3199, H256::ZERO, H256::ZERO);
        let anchor_root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(0),
            anchor_root,
            Checkpoint::default(),
            3200,
        );
        store
            .insert_signed_block(anchor_root, block)
            .expect("insert anchor");
        store
            .index_beacon_anchor(anchor_root)
            .expect("anchor indexed");
        store.set_head_payload_status(anchor_root, PayloadStatus::Full);
        let envelope = reveal(&mut store, 3199, anchor_root, hash(1));
        assert_eq!(store.anchor_slot(), 3200);

        assert_eq!(served(&store, 3199, 1), vec![envelope.clone()]);
        assert_eq!(served(&store, 3199, 4), vec![envelope]);
        let refusal = |start_slot, count| envelopes_by_range(&store, None, start_slot, count).err();
        assert_eq!(refusal(3198, 1), Some(RangeRefusal::BeforeAnchor));
        assert_eq!(refusal(3198, 4), Some(RangeRefusal::BeforeAnchor));
    }

    /// The answer stops once the budget has gone out: it overshoots by less
    /// than one envelope, and what it sends is a prefix of the window.
    #[test]
    fn by_range_stops_once_the_byte_budget_is_spent() {
        let mut store = beacon_store();
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 5);
        let size = envelopes[0].to_ssz().len();
        assert!(envelopes.iter().all(|e| e.to_ssz().len() == size));

        // Two envelopes spend a budget of exactly two.
        assert_eq!(served_within(&store, 1, 5, 2 * size), envelopes[..2]);
        // One byte short of that is still two; one byte over takes a third.
        assert_eq!(served_within(&store, 1, 5, 2 * size - 1), envelopes[..2]);
        assert_eq!(served_within(&store, 1, 5, 2 * size + 1), envelopes[..3]);
        // A budget the window fits under changes nothing.
        assert_eq!(served_within(&store, 1, 5, 5 * size), envelopes);
        assert_eq!(served(&store, 1, 5), envelopes);
    }

    /// "Clients MUST respond with at least the first [...] that exists in the
    /// range": however small the budget, an answer is never cut to nothing.
    #[test]
    fn by_range_sends_the_first_envelope_whatever_the_budget() {
        let mut store = beacon_store();
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 3);

        assert_eq!(served_within(&store, 1, 3, 1), envelopes[..1]);
        // The first that exists, which need not be at the first slot asked.
        assert_eq!(served_within(&store, 2, 2, 1), envelopes[1..2]);
    }

    /// A requester that asks again from the slot after the last envelope it
    /// got collects the whole window, whatever the budget cut each answer to.
    #[test]
    fn asking_again_after_each_short_answer_collects_the_window() {
        let mut store = beacon_store();
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 7);
        let size = envelopes[0].to_ssz().len();
        let end_slot = 7;

        let mut collected = Vec::new();
        let mut requests = 0;
        let mut start_slot = 1;
        while start_slot <= end_slot {
            let answer = served_within(&store, start_slot, end_slot - start_slot + 1, 2 * size);
            requests += 1;
            let Some(last) = answer.last() else {
                break;
            };
            start_slot = last.message.payload.slot_number + 1;
            collected.extend(answer);
        }

        assert_eq!(collected, envelopes);
        // Two per answer: three full answers and the last envelope alone.
        assert_eq!(requests, 4);
    }

    /// The answer is a plan until it is sent: an envelope is read when its
    /// chunk is due, not when the request was answered.
    #[test]
    fn by_range_reads_each_envelope_as_it_is_sent() {
        let mut store = beacon_store();
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 3);
        let mut answer = envelopes_by_range(&store, None, 1, 3).expect("answered");
        assert_eq!(answer.remaining(), 3);

        let first = next(&mut answer).expect("the first envelope");
        assert_eq!(first.ssz, envelopes[0].to_ssz());
        assert_eq!(answer.remaining(), 2);

        // Slot 2's row is rewritten after the request was answered and before
        // its chunk is due. Same payload, so the chain still builds on it.
        let mut rewritten = envelopes[1].clone();
        rewritten.message.builder_index = 7;
        store.insert_verified_payload(2, &rewritten);

        let second = next(&mut answer).expect("the second envelope");
        assert_eq!(second.ssz, rewritten.to_ssz());
    }

    fn envelope_key(slot: u64, root: &H256) -> Vec<u8> {
        let mut key = slot.to_be_bytes().to_vec();
        key.extend_from_slice(&root.0);
        key
    }

    /// A row that does not read ends the answer where it is, without a panic
    /// and without failing the stream: the peer keeps what it was sent.
    #[test]
    fn by_range_ends_the_answer_at_a_row_that_fails_to_read() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_on(backend.clone(), 0);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 3);
        let corrupt = envelope_key(2, &envelopes[1].message.beacon_block_root);
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(corrupt, vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        let mut answer = envelopes_by_range(&store, None, 1, 3).expect("answered");
        let first = next(&mut answer).expect("the first envelope");
        assert_eq!(first.ssz, envelopes[0].to_ssz());
        assert_eq!(next(&mut answer), None);
        // Over for good: slot 3's envelope is not sent past the gap.
        assert_eq!(answer.remaining(), 0);
        assert_eq!(next(&mut answer), None);
    }

    /// A canonical block row that does not decode, met while the answer is
    /// planned, refuses the window with a server error rather than a panic on
    /// the swarm's task.
    #[test]
    fn by_range_refuses_a_window_whose_block_row_does_not_decode() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_on(backend.clone(), 0);
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        let root_2 = extend_chain(&mut store, gloas_block(2, root_1, hash(1)));
        extend_chain(&mut store, gloas_block(3, root_2, hash(2)));
        // Slot 2's row, the successor slot 1 is judged by, keeps its fork tag
        // and nothing else.
        let row = backend
            .begin_read()
            .expect("read view")
            .get(Table::BlockHeaders, &root_2.to_ssz())
            .expect("read")
            .expect("slot 2's row");
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(root_2.to_ssz(), row[..1].to_vec())],
            )
            .expect("put");
        batch.commit().expect("commit");

        let refusal = envelopes_by_range(&store, None, 1, 1).err();
        assert_eq!(refusal, Some(RangeRefusal::Storage));
    }

    /// An envelope no chunk can carry is left out, and the budget is spent
    /// only on what is sent.
    #[test]
    fn by_range_skips_an_envelope_too_large_for_a_chunk_without_charging_it() {
        let mut store = beacon_store();
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        let root_2 = extend_chain(&mut store, gloas_block(2, root_1, hash(1)));
        let root_3 = extend_chain(&mut store, gloas_block(3, root_2, hash(2)));
        let mut oversized = test_support::envelope(root_1, 1, hash(1));
        oversized.message.payload.transactions =
            vec![vec![0u8; MAX_PAYLOAD_SIZE].into()].try_into().unwrap();
        assert!(!fits_one_chunk(oversized.to_ssz().len()));
        store.insert_verified_payload(1, &oversized);
        let sendable = vec![
            reveal(&mut store, 2, root_2, hash(2)),
            reveal(&mut store, 3, root_3, hash(3)),
        ];
        let size = sendable[0].to_ssz().len();

        assert_eq!(served(&store, 1, 3), sendable);
        // One byte more than an envelope: had the oversized one been charged,
        // the budget would be gone before the second.
        assert_eq!(served_within(&store, 1, 3, size + 1), sendable);
        assert_eq!(served_within(&store, 1, 3, size), sendable[..1]);
    }

    /// The whole path a peer sees: the answer goes through the codec's
    /// `write_response`, and reads back as the envelopes themselves.
    #[tokio::test]
    async fn a_by_range_answer_reads_back_as_its_envelopes() {
        // Gloas scheduled after mainnet's fulu, so the chunks carry a digest
        // only a gloas slot has.
        let base = Config::mainnet();
        let config = Config {
            gloas_fork_epoch: base.fulu_fork_epoch + 64,
            ..base
        };
        let first_slot = config.gloas_fork_epoch * preset::slots_per_epoch();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_with(backend, config.clone(), first_slot);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, first_slot + 1, 4);
        let size = envelopes[0].to_ssz().len();
        let protocol = StreamProtocol::new(EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1);
        let codec = || {
            Codec::beacon(BeaconContext {
                config: config.clone(),
                genesis_validators_root: H256::repeat_byte(0x4b),
            })
        };

        for (budget, expected) in [
            (ENVELOPES_BY_RANGE_BYTE_BUDGET, &envelopes[..]),
            (2 * size, &envelopes[..2]),
        ] {
            let answer = envelopes_by_range_within(&store, None, first_slot + 1, 4, budget)
                .expect("answered");
            let response =
                Response::success(ResponsePayload::ExecutionPayloadEnvelopesByRange(answer));
            let mut wire = Cursor::new(Vec::new());
            codec()
                .write_response(&protocol, &mut wire, response)
                .await
                .expect("writes");

            let read = codec()
                .read_response(&protocol, &mut Cursor::new(wire.into_inner()))
                .await
                .expect("reads");
            match read {
                Response::Success {
                    payload: ResponsePayload::ExecutionPayloadEnvelopes(read),
                } => assert_eq!(read, expected),
                other => panic!("read as {other}"),
            }
        }
    }

    /// The requester's side of the budget: an answer longer than it is read
    /// up to the envelope that crosses it, and the rest is left on the wire,
    /// so what a peer chooses to send does not decide what this node holds.
    #[tokio::test]
    async fn an_envelope_answer_is_read_up_to_the_readers_byte_budget() {
        let base = Config::mainnet();
        let config = Config {
            gloas_fork_epoch: base.fulu_fork_epoch + 64,
            ..base
        };
        let genesis_validators_root = H256::repeat_byte(0x4b);
        let first_slot = config.gloas_fork_epoch * preset::slots_per_epoch();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_with(backend, config.clone(), first_slot);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, first_slot + 1, 4);
        let size = envelopes[0].to_ssz().len();
        let protocol = StreamProtocol::new(EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1);
        // The peer sends all four, whatever this node would have sent.
        let answer = envelopes_by_range(&store, None, first_slot + 1, 4).expect("answered");
        let response = Response::success(ResponsePayload::ExecutionPayloadEnvelopesByRange(answer));
        let mut wire = Cursor::new(Vec::new());
        Codec::beacon(BeaconContext {
            config: config.clone(),
            genesis_validators_root,
        })
        .write_response(&protocol, &mut wire, response)
        .await
        .expect("writes");
        let wire = wire.into_inner();

        for (budget, read_count) in [
            (usize::MAX, 4),
            (2 * size + 1, 3),
            (2 * size, 2),
            (2 * size - 1, 2),
            // The first envelope is read under any budget.
            (1, 1),
            (0, 1),
        ] {
            let read = crate::beacon::encoding::decode_execution_payload_envelopes_response_within(
                &mut Cursor::new(wire.clone()),
                "envelopes",
                &config,
                genesis_validators_root,
                budget,
            )
            .await
            .expect("reads");
            assert!(read.error.is_none(), "budget {budget}");
            assert_eq!(read.items, envelopes[..read_count], "budget {budget}");
        }
    }

    #[test]
    fn by_root_serves_known_envelopes_in_request_order_and_skips_unknown_roots() {
        let (store, envelopes) = chain_with_every_payload_built_on();
        let roots: Vec<H256> = envelopes
            .iter()
            .map(|e| e.message.beacon_block_root)
            .collect();
        let asked = vec![roots[2], H256::repeat_byte(0xee), roots[0]];

        let served = by_root(&store, &asked);

        assert_eq!(served, vec![envelopes[2].clone(), envelopes[0].clone()]);
    }

    #[test]
    fn by_root_looks_at_no_more_than_the_limit() {
        let (store, envelopes) = chain_with_every_payload_built_on();
        let known = envelopes[0].message.beacon_block_root;
        let mut asked = vec![H256::repeat_byte(0xee); MAX_REQUEST_PAYLOADS as usize];
        asked.push(known);

        assert!(by_root(&store, &asked).is_empty());
    }

    /// By root there is no chain rule: an envelope the canonical chain did
    /// not build on is served when it is asked for by name.
    #[test]
    fn by_root_serves_an_envelope_the_chain_did_not_build_on() {
        let mut store = beacon_store();
        let root_1 = extend_chain(&mut store, gloas_block(1, H256::ZERO, hash(0)));
        // Slot 2 builds on slot 1's empty branch.
        extend_chain(&mut store, gloas_block(2, root_1, hash(0)));
        let envelope = reveal(&mut store, 1, root_1, hash(1));

        assert!(served(&store, 1, 1).is_empty());
        assert_eq!(by_root(&store, &[root_1]), vec![envelope]);
    }

    /// A by-root row is checked before it is sent, like a by-range one: a
    /// row that does not decode ends the answer where it is, so the peer
    /// keeps the envelopes it was sent instead of failing to read the lot.
    #[test]
    fn by_root_ends_the_answer_at_a_row_that_does_not_decode() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_on(backend.clone(), 0);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 3);
        let roots: Vec<H256> = envelopes
            .iter()
            .map(|envelope| envelope.message.beacon_block_root)
            .collect();
        let corrupt = envelope_key(2, &roots[1]);
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(corrupt, vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        let mut answer = envelopes_by_root(&store, None, &roots).expect("plan");
        let first = next(&mut answer).expect("the first envelope");
        assert_eq!(first.ssz, envelopes[0].to_ssz());
        assert_eq!(next(&mut answer), None);
        // Over for good: nothing is sent past the row that failed.
        assert_eq!(answer.remaining(), 0);
        assert_eq!(next(&mut answer), None);

        // Asked for alone, the corrupt row answers empty, not garbage.
        assert!(by_root(&store, &roots[1..2]).is_empty());
    }

    /// A block row that names no slot fails the plan, which the handler
    /// answers with a server error: a peer names whatever root it likes, so
    /// reading one must not panic the P2P actor.
    #[test]
    fn by_root_naming_a_corrupt_block_row_is_refused_not_a_panic() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_store_on(backend.clone(), 0);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 2);
        let roots: Vec<H256> = envelopes
            .iter()
            .map(|envelope| envelope.message.beacon_block_root)
            .collect();
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(roots[1].to_ssz(), vec![0xff; 3])],
            )
            .expect("put");
        batch.commit().expect("commit");

        let refused = envelopes_by_root(&store, None, &roots).err();
        assert!(
            matches!(refused, Some(ethlambda_storage::Error::CorruptBlock(root)) if root == roots[1]),
            "{refused:?}"
        );
        assert_eq!(by_root(&store, &roots[..1]), envelopes[..1]);
    }

    /// A root named over and over is answered once, so one stored envelope
    /// cannot fill a whole answer.
    #[test]
    fn by_root_answers_a_repeated_root_once() {
        let (store, envelopes) = chain_with_every_payload_built_on();
        let roots: Vec<H256> = envelopes
            .iter()
            .map(|e| e.message.beacon_block_root)
            .collect();
        let repeated = vec![roots[1]; MAX_REQUEST_PAYLOADS as usize];
        assert_eq!(by_root(&store, &repeated), envelopes[1..2]);

        // Each at its first place, whatever comes between.
        let asked = [roots[2], roots[0], roots[2], roots[1], roots[0]];
        let once = vec![
            envelopes[2].clone(),
            envelopes[0].clone(),
            envelopes[1].clone(),
        ];
        assert_eq!(by_root(&store, &asked), once);
    }

    /// The by-root answer stops once its budget has gone out, in the order
    /// asked, and always carries the first envelope it has: "Clients MUST
    /// respond with at least one payload envelope, if they have it."
    #[test]
    fn by_root_stops_once_the_byte_budget_is_spent() {
        let mut store = beacon_store();
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, 5);
        let size = envelopes[0].to_ssz().len();
        // Newest first, with a root this node has nothing for in the lead.
        let mut asked = vec![H256::repeat_byte(0xee)];
        asked.extend(envelopes.iter().rev().map(|e| e.message.beacon_block_root));
        let newest_first: Vec<_> = envelopes.iter().rev().cloned().collect();
        let within =
            |budget| drain(envelopes_by_root_within(&store, None, &asked, budget).expect("plan"));

        assert_eq!(within(2 * size), newest_first[..2]);
        assert_eq!(within(2 * size + 1), newest_first[..3]);
        // The unknown root costs nothing, and the first held one is sent
        // however small the budget.
        assert_eq!(within(1), newest_first[..1]);
        assert_eq!(within(5 * size), newest_first);
        assert_eq!(by_root(&store, &asked), newest_first);
    }

    /// The by-root answer goes through the codec's `write_response` and
    /// reads back as the envelopes themselves, in the order asked.
    #[tokio::test]
    async fn a_by_root_answer_reads_back_as_its_envelopes() {
        let base = Config::mainnet();
        let config = Config {
            gloas_fork_epoch: base.fulu_fork_epoch + 64,
            ..base
        };
        let first_slot = config.gloas_fork_epoch * preset::slots_per_epoch();
        let mut store = beacon_store_on(Arc::new(InMemoryBackend::new()), first_slot);
        let envelopes = extend_with_full_slots(&mut store, H256::ZERO, first_slot + 1, 3);
        let asked: Vec<H256> = envelopes
            .iter()
            .rev()
            .map(|e| e.message.beacon_block_root)
            .collect();
        let newest_first: Vec<_> = envelopes.iter().rev().cloned().collect();
        let protocol = StreamProtocol::new(EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);
        let codec = || {
            Codec::beacon(BeaconContext {
                config: config.clone(),
                genesis_validators_root: H256::repeat_byte(0x4b),
            })
        };

        let answer = envelopes_by_root(&store, None, &asked).expect("plan");
        let response = Response::success(ResponsePayload::ExecutionPayloadEnvelopesByRoot(answer));
        let mut wire = Cursor::new(Vec::new());
        codec()
            .write_response(&protocol, &mut wire, response)
            .await
            .expect("writes");

        let read = codec()
            .read_response(&protocol, &mut Cursor::new(wire.into_inner()))
            .await
            .expect("reads");
        match read {
            Response::Success {
                payload: ResponsePayload::ExecutionPayloadEnvelopes(read),
            } => assert_eq!(read, newest_first),
            other => panic!("read as {other}"),
        }
    }

    use ethlambda_engine::mock::{MockBodies, Mode};

    /// `total` canonical slots from slot 1, each payload with a transaction of
    /// its own, the envelopes of the slots in `blinded` stored without it.
    fn chain_with_blinded_slots(
        total: u64,
        blinded: &[u64],
    ) -> (Store, Vec<gloas::SignedExecutionPayloadEnvelope>) {
        chain_with_blinded_slots_on(Arc::new(InMemoryBackend::new()), total, blinded)
    }

    fn chain_with_blinded_slots_on(
        backend: Arc<InMemoryBackend>,
        total: u64,
        blinded: &[u64],
    ) -> (Store, Vec<gloas::SignedExecutionPayloadEnvelope>) {
        let mut store = beacon_store_on(backend, 0);
        let mut envelopes = extend_with_full_slots(&mut store, H256::ZERO, 1, total);
        for (slot, envelope) in (1..).zip(&mut envelopes) {
            envelope.message.payload.transactions =
                vec![vec![slot as u8; 100].into()].try_into().unwrap();
            store.insert_verified_payload(slot, envelope);
            if blinded.contains(&slot) {
                let root = envelope.message.beacon_block_root;
                let row = (slot, root, BlindedEnvelope::from(envelope.clone()));
                assert_eq!(store.blind_envelopes(vec![row]).expect("blinds"), 1);
            }
        }
        (store, envelopes)
    }

    /// Every slot `answer` sends, and how it ends. Checks that each envelope
    /// is the original's bytes.
    async fn sent_slots<I>(
        mut answer: EnvelopeAnswer<I>,
        originals: &[gloas::SignedExecutionPayloadEnvelope],
    ) -> (Vec<u64>, Result<(), BodiesUnavailable>)
    where
        I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>> + Send + 'static,
    {
        let mut slots = Vec::new();
        loop {
            match answer.next_envelope().await {
                Ok(Some(chunk)) => {
                    assert_eq!(chunk.ssz, originals[chunk.slot as usize - 1].to_ssz());
                    slots.push(chunk.slot);
                }
                Ok(None) => return (slots, Ok(())),
                Err(err) => return (slots, Err(err)),
            }
        }
    }

    /// Blinded envelopes go out as the bytes they were stored as, in slot
    /// order among the whole ones, a run of them asked for in one request.
    #[tokio::test]
    async fn blinded_envelopes_are_completed_in_batches_before_they_are_sent() {
        let (store, envelopes) = chain_with_blinded_slots(5, &[1, 2, 3, 5]);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));

        let answer = envelopes_by_range(&store, Some(engine.clone()), 1, 5).expect("answered");
        assert_eq!(answer.remaining(), 5);
        let sent = sent_slots(answer, &envelopes).await;
        assert_eq!(sent, (vec![1, 2, 3, 4, 5], Ok(())));
        assert_eq!(mock.requests(), vec![3, 1]);

        // The byte budget counts what goes out, not what is stored, and no
        // body it leaves no room for is asked for.
        let budget = envelopes[0].to_ssz().len() + 1;
        let answer = envelopes_by_range_within(&store, Some(engine), 1, 5, budget);
        let sent = sent_slots(answer.expect("answered"), &envelopes).await;
        assert_eq!(sent, (vec![1, 2], Ok(())));
        assert_eq!(mock.requests(), vec![3, 1, 2]);
    }

    /// A row that fails to read ends the answer when it cuts a batch of
    /// blinded envelopes short too: nothing is sent past the gap.
    #[tokio::test]
    async fn a_row_that_fails_to_read_inside_a_batch_ends_the_answer_after_it() {
        let backend = Arc::new(InMemoryBackend::new());
        let (store, envelopes) = chain_with_blinded_slots_on(backend.clone(), 4, &[1, 2]);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        let corrupt = envelope_key(3, &envelopes[2].message.beacon_block_root);
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(corrupt, vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        let answer = envelopes_by_range(&store, Some(engine), 1, 4).expect("answered");
        let sent = sent_slots(answer, &envelopes).await;
        assert_eq!(sent, (vec![1, 2], Ok(())));
    }

    /// A long run of blinded envelopes is asked for 32 at a time.
    #[tokio::test]
    async fn a_request_for_bodies_names_at_most_what_every_client_accepts() {
        let slots: Vec<u64> = (1..=40).collect();
        let (store, envelopes) = chain_with_blinded_slots(40, &slots);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));

        let answer = envelopes_by_range(&store, Some(engine), 1, 40).expect("answered");
        assert_eq!(sent_slots(answer, &envelopes).await, (slots, Ok(())));
        assert_eq!(mock.requests(), vec![32, 8]);
    }

    /// A missing body ends a range where it is, so that no gap reads as a slot
    /// without a payload, and refuses it when nothing came before. By root the
    /// envelope is left out and the rest is sent.
    #[tokio::test]
    async fn a_missing_body_ends_a_range_and_is_left_out_by_root() {
        let (store, envelopes) = chain_with_blinded_slots(4, &[2, 3]);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        mock.forget(&envelopes[1]);
        let engine = Some(engine);

        let from_1 = envelopes_by_range(&store, engine.clone(), 1, 4).expect("answered");
        assert_eq!(sent_slots(from_1, &envelopes).await, (vec![1], Ok(())));
        let from_2 = envelopes_by_range(&store, engine.clone(), 2, 3).expect("answered");
        let refused = (vec![], Err(BodiesUnavailable));
        assert_eq!(sent_slots(from_2, &envelopes).await, refused);

        let roots: Vec<H256> = envelopes
            .iter()
            .map(|envelope| envelope.message.beacon_block_root)
            .collect();
        let by_root = envelopes_by_root(&store, engine, &roots).expect("plan");
        let sent = sent_slots(by_root, &envelopes).await;
        assert_eq!(sent, (vec![1, 3, 4], Ok(())));

        // Without an execution client no blinded envelope can be completed.
        let by_root = envelopes_by_root(&store, None, &roots).expect("plan");
        assert_eq!(sent_slots(by_root, &envelopes).await, (vec![1, 4], Ok(())));
    }

    /// An execution client that does not answer is asked once per answer, and
    /// the peer hears `RESOURCE_UNAVAILABLE` over the codec, not an empty
    /// range, before the exchange times out.
    #[tokio::test]
    async fn a_range_no_body_can_be_had_for_is_resource_unavailable_on_the_wire() {
        let (store, envelopes) = chain_with_blinded_slots(3, &[1, 2]);
        let (engine, mock) = MockBodies::start().await;
        mock.set_mode(Mode::Silent);

        let answer = envelopes_by_range(&store, Some(engine.clone()), 1, 3).expect("answered");
        let response = Response::success(ResponsePayload::ExecutionPayloadEnvelopesByRange(answer));
        let protocol = StreamProtocol::new(EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1);
        let codec = || {
            Codec::beacon(BeaconContext {
                config: gloas_config_from(0),
                genesis_validators_root: H256::repeat_byte(0x4b),
            })
        };
        let mut wire = Cursor::new(Vec::new());
        codec()
            .write_response(&protocol, &mut wire, response)
            .await
            .expect("writes");
        let read = codec()
            .read_response(&protocol, &mut Cursor::new(wire.into_inner()))
            .await
            .expect("reads");
        match read {
            Response::Error { code, .. } => assert_eq!(code, ResponseCode::RESOURCE_UNAVAILABLE),
            other => panic!("read as {other}"),
        }
        assert_eq!(mock.requests(), vec![2]);

        // Asked by root, the whole envelope still goes out.
        let roots = [0, 2, 1].map(|index: usize| envelopes[index].message.beacon_block_root);
        mock.set_mode(Mode::WithoutMethod);
        let by_root = envelopes_by_root(&store, Some(engine), &roots).expect("plan");
        assert_eq!(sent_slots(by_root, &envelopes).await, (vec![3], Ok(())));
        assert_eq!(mock.requests(), vec![2, 1]);
    }
}
