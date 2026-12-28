//! How this chain's request/response bodies go on and off the wire.
//!
//! The counterpart of [`crate::beacon::encoding`]. Everything above these two
//! modules is shared: one `Request`, one `ResponsePayload`, one dispatch, one
//! set of handlers. Encoding is where the chains genuinely differ, so it is
//! where the split lives.
//!
//! Beacon's half is all version dispatch, because three of its protocols carry
//! a different container per negotiated version. This half has no versions at
//! all, and no `<context-bytes>` on any chunk: every container here has had one
//! shape for the chain's whole life, so there is nothing for a chunk to say
//! about which one it is.

use std::io;

use ethlambda_storage::StoredBlocks;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::SignedBeaconBlock;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::block::SignedBlock;
use libp2p::futures::{AsyncRead, AsyncWrite};
use libssz::{SszDecode, SszEncode};
use tracing::{error, warn};

use super::messages::{BlocksByRootRequest, LeanBlocksByRangeRequest, Status};
use super::protocols;
use crate::beacon::encoding::read_next_stored_block;
use crate::req_resp::codec::{write_error_chunk, write_success_chunk};
use crate::req_resp::encoding::{
    BLOCKS_RESPONSE_BYTE_BUDGET, ChunkLimits, ChunkedResponse, ErrorChunk, fits_one_chunk, invalid,
    read_chunked_response,
};
use crate::req_resp::messages::BlocksByRangeRequest;
use crate::req_resp::messages::{Request, Response, ResponseCode, ResponsePayload, error_message};

/// This chain's chunks carry no context bytes. Named rather than written as a
/// bare `0`/`&[]` at each call site, so the reason travels with the value.
const NO_CONTEXT: &[u8] = &[];

/// Decode a request body on one of this chain's protocols.
///
/// `None` when `protocol` is not one of them, which is how the codec asks both
/// chains in turn without either knowing about the other.
pub fn decode_request(protocol: &str, payload: &[u8]) -> Option<io::Result<Request>> {
    let request = match protocol {
        protocols::STATUS_V1 => Status::from_ssz_bytes(payload).map(Request::LeanStatus),
        protocols::BLOCKS_BY_ROOT_V1 => {
            BlocksByRootRequest::from_ssz_bytes(payload).map(Request::BlocksByRoot)
        }
        protocols::BLOCKS_BY_RANGE_V1 => LeanBlocksByRangeRequest::from_ssz_bytes(payload)
            .map(|wire| Request::BlocksByRange(wire.into())),
        _ => return None,
    };
    Some(request.map_err(|err| invalid(format!("{err:?}"))))
}

/// Encode a `status/1` body.
pub fn encode_status(status: &Status) -> Vec<u8> {
    status.to_ssz()
}

/// Encode a `blocks_by_root/1` body.
pub fn encode_blocks_by_root(request: &BlocksByRootRequest) -> Vec<u8> {
    request.to_ssz()
}

/// Encode a `blocks_by_range/1` body, which is the shared request minus the
/// `step` this chain's wire has no field for.
pub fn encode_blocks_by_range(request: &BlocksByRangeRequest) -> Vec<u8> {
    LeanBlocksByRangeRequest::from(request).to_ssz()
}

/// This chain's wire body for a slot window: the shared request without `step`.
impl From<&BlocksByRangeRequest> for LeanBlocksByRangeRequest {
    fn from(request: &BlocksByRangeRequest) -> Self {
        Self {
            start_slot: request.start_slot,
            count: request.count,
        }
    }
}

/// The shared request a wire body describes.
///
/// `step` becomes 1, which is what this chain not having the field means. It is
/// never anything else, so the lean handler has nothing to check.
impl From<LeanBlocksByRangeRequest> for BlocksByRangeRequest {
    fn from(wire: LeanBlocksByRangeRequest) -> Self {
        Self::new(wire.start_slot, wire.count)
    }
}

/// Decode the body of a single-chunk `status/1` response.
pub fn decode_status_response(payload: &[u8]) -> io::Result<ResponsePayload> {
    Status::from_ssz_bytes(payload)
        .map(ResponsePayload::LeanStatus)
        .map_err(|err| invalid(format!("{err:?}")))
}

/// Read a block response, which is one chunk per block rather than one chunk.
///
/// The loop, the per-chunk metrics and the skip-on-error-code rule are
/// [`read_chunked_response`]'s, shared with beacon's block response; what is
/// this chain's own is that a chunk has no context bytes to read and decodes as
/// exactly one container.
///
/// `asked` is how many blocks the request asked for: an answer of more is an
/// `Err`. So is an I/O error other than `UnexpectedEof`, and a chunk that is
/// not a `SignedBlock`. Anything else is an answer, possibly an empty one, read
/// up to [`BLOCKS_RESPONSE_BYTE_BUDGET`].
pub async fn decode_blocks_response<T>(
    io: &mut T,
    protocol_label: &str,
    asked: usize,
) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let limits = ChunkLimits {
        has_context: false,
        // The widest answer either of this chain's block protocols can be asked
        // for: `blocks_by_range` is refused above it, and `blocks_by_root`
        // cannot name more roots than the request list holds.
        max_chunks: asked.min(protocols::MAX_REQUEST_BLOCKS as usize),
        max_bytes: Some(BLOCKS_RESPONSE_BYTE_BUDGET),
    };
    let answer = read_chunked_response(io, protocol_label, limits, |_, payload| {
        SignedBlock::from_ssz_bytes(payload)
            .map(SignedBeaconBlock::Lean)
            .map_err(|err| invalid(format!("{err:?}")))
    })
    .await?;

    Ok(blocks_response(answer))
}

/// The response a block answer reads as: the blocks it carried, unless it
/// carried an error chunk, in which case it is that error, whatever blocks came
/// before it. Shared with beacon's block answers.
///
/// A range answer that ends in an error did not serve the slots after its last
/// block, so handing over its blocks as the answer would have range sync take
/// the rest of the range as empty and move past it; as an error, the batch
/// fails and is asked of another peer.
pub(crate) fn blocks_response(answer: ChunkedResponse<SignedBeaconBlock>) -> Response {
    chunked_response(answer, ResponsePayload::Blocks)
}

/// The response any chunked answer reads as: its items as `payload` makes
/// them, unless it carried an error chunk, in which case it is that error,
/// whatever came before it. A column or envelope answer that stopped on an
/// error is an error as a block answer is: its sender said it did not serve
/// the rest, and taken for a short answer it would read as a peer that had
/// nothing more, or nothing at all.
pub(crate) fn chunked_response<V>(
    answer: ChunkedResponse<V>,
    payload: impl FnOnce(Vec<V>) -> ResponsePayload,
) -> Response {
    match answer.error {
        Some(ErrorChunk { code, message }) => Response::error(code, message),
        None => Response::success(payload(answer.items)),
    }
}

/// Write a block response: one result code and one payload per block.
///
/// Each block is encoded before its code byte goes out, so an oversized block
/// is skipped rather than leaving a SUCCESS byte on the wire with no payload
/// behind it. An empty response is a stream that just ends.
pub async fn write_blocks_response<T>(
    io: &mut T,
    label: &'static str,
    blocks: &[SignedBeaconBlock],
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    for block in blocks {
        // `SignedBeaconBlock` spans both chains, so this is the one place a
        // beacon-shaped block could be written onto a lean stream. It would
        // encode without complaint and decode as garbage at the peer, so it is
        // refused here rather than trusted to be impossible: a lean directory
        // holding one would mean the store's chain tag lied.
        if block.fork_name() != ForkName::Lean {
            error!(
                slot = block.slot(),
                fork = %block.fork_name(),
                "Refusing to write a non-lean block to a lean block response"
            );
            continue;
        }
        let encoded = block.to_ssz();
        if !fits_one_chunk(encoded.len()) {
            warn!(
                size = encoded.len(),
                "Skipping oversized block in block response"
            );
            continue;
        }
        write_success_chunk(io, label, NO_CONTEXT, encoded).await?;
    }
    Ok(())
}

/// Write one of this node's own block answers (by range or by root), reading
/// each block out of the store just before its chunk goes out.
///
/// The same chunks as [`write_blocks_response`], without the answer ever being
/// in memory whole: one block is held at a time, and the next is read only
/// once the peer has taken this one. An answer may name `MAX_REQUEST_BLOCKS`
/// blocks, and building it first put every one of them in memory, read on the
/// p2p actor, per request.
///
/// Each read is beacon's ([`crate::beacon::encoding::read_next_stored_block`]):
/// on the blocking pool, under one of the stored block reader permits both
/// chains share. A lean block is reassembled from its header, body and proof
/// rows, and that reassembly panics on a row that does not decode, so a
/// panicking read ends this answer alone instead of the actor. A read that
/// fails ends the answer: the blocks before it go out, then one
/// `SERVER_ERROR` chunk, and the stream closes. A block of another fork and a
/// block too large for one chunk are skipped, as [`write_blocks_response`]
/// skips them. A root this node does not hold is left out, as the protocols
/// allow.
pub async fn write_stored_blocks_response<T>(
    io: &mut T,
    label: &'static str,
    answer: &mut StoredBlocks,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    while let Some(next) = read_next_stored_block(answer).await {
        let block = match next {
            Ok(block) => block,
            Err(failure) => {
                error!(%failure, "Failed to serve a stored lean block; ending the answer");
                let message = error_message("failed to read blocks");
                return write_error_chunk(io, label, ResponseCode::SERVER_ERROR, &message).await;
            }
        };
        if block.fork != ForkName::Lean {
            error!(
                block_root = %ShortRoot(&block.root.0),
                fork = %block.fork,
                "Refusing to write a non-lean block to a lean block response"
            );
            continue;
        }
        if !fits_one_chunk(block.ssz.len()) {
            warn!(
                block_root = %ShortRoot(&block.root.0),
                size = block.ssz.len(),
                "Skipping oversized block in block response"
            );
            continue;
        }
        write_success_chunk(io, label, NO_CONTEXT, block.ssz).await?;
    }
    Ok(())
}
