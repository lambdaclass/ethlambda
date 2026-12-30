//! How this chain's request/response bodies go on and off the wire.
//!
//! The counterpart of [`crate::lean::encoding`]. Everything above these two
//! modules is shared: one `Request`, one `ResponsePayload`, one dispatch, one
//! set of handlers. Encoding is where the chains genuinely differ, so it is
//! where the split lives.
//!
//! The two block *requests* are not among the differences. What a peer is
//! asking for is the same question on either chain, so
//! [`crate::req_resp::Request`] carries one request for both wires: a shared
//! struct of its own for the range, which belongs to neither wire, and lean's
//! container for the root list, whose contents beacon sends bare. The
//! conversions below are the whole of what this wire adds: a deprecated `step`
//! on the range body, and no container around the root list. See
//! [`crate::req_resp::messages::Request`].
//!
//! Two things differ here. The first is **version dispatch**: `status` and
//! `metadata` carry a different container per negotiated version, and picking
//! the wrong one puts a short body on the wire. The second is
//! **`<context-bytes>`**: a block chunk names the fork its payload is shaped
//! for, because a `SignedBeaconBlock` has had seven shapes and SSZ carries no
//! type tag. Lean has neither.
//!
//! The context bytes follow the spec's rule verbatim: the epoch is
//! `compute_epoch_at_slot(signed_beacon_block.message.slot)`, and the digest is
//! `compute_fork_digest(genesis_validators_root, epoch)` at that epoch. It is
//! computed per chunk rather than looked up in a per-fork table, because from
//! fulu on the digest also moves at every blob-schedule boundary, so a fork
//! name alone does not determine it. The two data column sidecar protocols
//! share this exact rule, keyed off `signed_block_header.message.slot` rather
//! than a block's own slot, since a sidecar carries a header rather than a
//! full block.

use std::io;
use std::sync::{Arc, LazyLock};

use ethlambda_storage::{
    StoredBlock, StoredBlocks, StoredDataColumn, StoredDataColumns, StoredEnvelope,
};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::DataColumnSidecar;
use ethlambda_types::beacon::containers::SignedBeaconBlock;
use ethlambda_types::beacon::containers::SignedExecutionPayloadEnvelope;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_digest::compute_fork_digest;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::Root;
use libp2p::futures::{AsyncRead, AsyncWrite};
use libssz::{SszDecode, SszEncode};
use tokio::sync::Semaphore;
use tracing::{error, warn};

use super::decode;
use super::fork_schedule::ForkSchedule;
use super::messages::{
    BeaconBlocksByRangeRequest, BeaconMetaData, BeaconStatus, MetaDataV1, MetaDataV2, MetaDataV3,
    StatusV1, StatusV2,
};
use super::protocols::{self, MAX_REQUEST_BLOCKS_DENEB};
use crate::req_resp::bounds;
use crate::req_resp::codec::{write_error_chunk, write_success_chunk};
use crate::req_resp::encoding::{
    BLOCKS_RESPONSE_BYTE_BUDGET, ChunkLimits, invalid, read_bounded_chunked_response,
};
/// What [`decode_blocks_response`] reads to: the blocks, and the error chunk
/// the answer stopped on, if any.
pub use crate::req_resp::encoding::{ChunkedResponse, ErrorChunk};
use crate::req_resp::envelopes::{ENVELOPE_RESPONSE_BYTE_BUDGET, EnvelopeAnswer};
use crate::req_resp::messages::{BlocksByRangeRequest, ResponseCode, error_message};

/// This chain's wire body for a slot window. Every field is shared, since this
/// is the wire the shared request's `step` exists for.
impl From<&BlocksByRangeRequest> for BeaconBlocksByRangeRequest {
    fn from(request: &BlocksByRangeRequest) -> Self {
        Self {
            start_slot: request.start_slot,
            count: request.count,
            step: request.step,
        }
    }
}

/// The shared request a wire body describes.
///
/// `step` is carried through rather than validated here. The spec deprecates it
/// and says a requester MUST set it to 1, but a peer that gets that wrong
/// deserves to be told which rule it broke, and only a handler holding the
/// response channel can say so; refusing at decode drops the stream instead.
/// See `handle_beacon_blocks_by_range_request`.
impl From<BeaconBlocksByRangeRequest> for BlocksByRangeRequest {
    fn from(wire: BeaconBlocksByRangeRequest) -> Self {
        Self {
            start_slot: wire.start_slot,
            count: wire.count,
            step: wire.step,
        }
    }
}

/// Encode a `Status` for the negotiated protocol version.
///
/// A version mismatch is an error rather than a conversion: a v1 value written
/// on a v2 stream would be eight bytes short and the peer would read a
/// truncated container, which is worse than a refused write.
pub fn encode_status(protocol: &str, status: &BeaconStatus) -> io::Result<Vec<u8>> {
    match (protocol, status) {
        (protocols::STATUS_V1, BeaconStatus::V1(status)) => Ok(status.to_ssz()),
        (protocols::STATUS_V2, BeaconStatus::V2(status)) => Ok(status.to_ssz()),
        _ => Err(invalid(format!(
            "status version does not match protocol {protocol}"
        ))),
    }
}

pub fn decode_status(protocol: &str, payload: &[u8]) -> io::Result<BeaconStatus> {
    match protocol {
        protocols::STATUS_V1 => StatusV1::from_ssz_bytes(payload)
            .map(BeaconStatus::V1)
            .map_err(|err| invalid(format!("{err:?}"))),
        protocols::STATUS_V2 => StatusV2::from_ssz_bytes(payload)
            .map(BeaconStatus::V2)
            .map_err(|err| invalid(format!("{err:?}"))),
        _ => Err(invalid(format!("not a status protocol: {protocol}"))),
    }
}

pub fn encode_metadata(protocol: &str, metadata: &BeaconMetaData) -> io::Result<Vec<u8>> {
    match (protocol, metadata) {
        (protocols::METADATA_V1, BeaconMetaData::V1(value)) => Ok(value.to_ssz()),
        (protocols::METADATA_V2, BeaconMetaData::V2(value)) => Ok(value.to_ssz()),
        (protocols::METADATA_V3, BeaconMetaData::V3(value)) => Ok(value.to_ssz()),
        _ => Err(invalid(format!(
            "metadata version does not match protocol {protocol}"
        ))),
    }
}

pub fn decode_metadata(protocol: &str, payload: &[u8]) -> io::Result<BeaconMetaData> {
    match protocol {
        protocols::METADATA_V1 => MetaDataV1::from_ssz_bytes(payload)
            .map(BeaconMetaData::V1)
            .map_err(|err| invalid(format!("{err:?}"))),
        protocols::METADATA_V2 => MetaDataV2::from_ssz_bytes(payload)
            .map(BeaconMetaData::V2)
            .map_err(|err| invalid(format!("{err:?}"))),
        protocols::METADATA_V3 => MetaDataV3::from_ssz_bytes(payload)
            .map(BeaconMetaData::V3)
            .map_err(|err| invalid(format!("{err:?}"))),
        _ => Err(invalid(format!("not a metadata protocol: {protocol}"))),
    }
}

/// Write a block response: one result code, one `ForkDigest` and one payload per
/// block.
///
/// The counterpart of [`crate::lean::encoding::write_blocks_response`], and the
/// same shape apart from the four context bytes. Each block is encoded before
/// its code byte goes out, so an oversized block is skipped rather than leaving
/// a SUCCESS byte on the wire with no payload behind it. An empty response is a
/// stream that just ends, which is the honest answer for a range this node does
/// not hold.
pub async fn write_blocks_response<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    blocks: &[SignedBeaconBlock],
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    for block in blocks {
        let encoded = block.to_ssz();
        if !fits_one_chunk(encoded.len()) {
            warn!(
                slot = block.slot(),
                size = encoded.len(),
                "Skipping oversized block in beacon block response"
            );
            continue;
        }
        // The block's own epoch, not the one this node runs on, so a backfill
        // labels each chunk with its own fork.
        let epoch = block.slot() / preset::slots_per_epoch();
        let digest = compute_fork_digest(config, genesis_validators_root, epoch);
        write_success_chunk(io, label, &digest, encoded).await?;
    }
    Ok(())
}

/// How many stored block answers may read a block from the store at once,
/// across every peer. Each read takes one permit and gives it back before
/// its chunk is written, so a slow peer holds none while it is written to.
pub(crate) const MAX_STORED_BLOCK_READERS: usize = 8;

pub(crate) static STORED_BLOCK_READERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_STORED_BLOCK_READERS)));

/// Write one of this node's own block answers (by range or by root), reading
/// each block out of the store just before its chunk goes out.
///
/// The same chunks as [`write_blocks_response`], without the answer ever
/// being in memory whole or a block being decoded and encoded again: one
/// block is held at a time, and the next is read only once the peer has taken
/// this one. A block answer may name `MAX_REQUEST_BLOCKS_DENEB` blocks, each
/// up to a chunk's worth of execution payload, so holding the whole answer
/// put that many full blocks in memory per request. The context bytes come
/// from the block's own slot, read out of its bytes (`decode::block_slot`), so
/// an answer spanning a fork or blob-parameter boundary labels each chunk
/// with its own digest, exactly as when the block is in hand.
///
/// Each read runs on the blocking pool, under one of
/// [`MAX_STORED_BLOCK_READERS`] permits: it is a RocksDB point read that may
/// go to disk, plus a decode of the row as its fork when the store has not
/// checked those bytes before. A block too large for one chunk is skipped, as
/// [`write_blocks_response`] skips it. A row that fails to read, or that does
/// not decode, ends the answer: the blocks before it go out, then one
/// `SERVER_ERROR` chunk, and the stream closes. A root this node does not
/// hold is left out, as the protocols allow.
pub async fn write_stored_blocks_response<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    answer: &mut StoredBlocks,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    while let Some(next) = read_next_stored_block(answer).await {
        let block = match next {
            Ok(block) => block,
            Err(failure) => {
                error!(%failure, "Failed to serve a stored beacon block; ending the answer");
                let message = error_message("failed to read blocks");
                return write_error_chunk(io, label, ResponseCode::SERVER_ERROR, &message).await;
            }
        };
        if !fits_one_chunk(block.ssz.len()) {
            warn!(
                block_root = %ethlambda_types::ShortRoot(&block.root.0),
                size = block.ssz.len(),
                "Skipping oversized block in beacon block response"
            );
            continue;
        }
        let slot = match decode::block_slot(&block.ssz) {
            Ok(slot) => slot,
            Err(err) => {
                error!(
                    block_root = %ethlambda_types::ShortRoot(&block.root.0),
                    %err,
                    "A stored beacon block names no slot; ending the answer"
                );
                let message = error_message("failed to read blocks");
                return write_error_chunk(io, label, ResponseCode::SERVER_ERROR, &message).await;
            }
        };
        let epoch = slot / preset::slots_per_epoch();
        let digest = compute_fork_digest(config, genesis_validators_root, epoch);
        write_success_chunk(io, label, &digest, block.ssz).await?;
    }
    Ok(())
}

/// The next block of `answer`, read on the blocking pool under a
/// [`STORED_BLOCK_READERS`] permit; `None` once the answer is over. A failed
/// read is `Some(Err(..))`, after which `answer` is left empty.
pub(crate) async fn read_next_stored_block(
    answer: &mut StoredBlocks,
) -> Option<Result<StoredBlock, String>> {
    if answer.remaining() == 0 {
        return None;
    }
    let Ok(permit) = Arc::clone(&STORED_BLOCK_READERS).acquire_owned().await else {
        // Never closed; a closed one only means no read can be made.
        return Some(Err("the block reader permits are closed".to_owned()));
    };
    let mut rest = answer.take_remaining();
    let read = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let next = rest.next();
        (rest, next)
    })
    .await;
    match read {
        Ok((rest, next)) => {
            let next = next?;
            // After a failure the answer ends whatever is left of it.
            if next.is_ok() {
                *answer = rest;
            }
            Some(next.map_err(|err| err.to_string()))
        }
        // `answer` stays the empty one `take_remaining` left behind.
        Err(err) => Some(Err(format!("the block read task failed: {err}"))),
    }
}

/// The fork a chunk's context bytes name, or `None` when they are no digest
/// the chain ever uses.
///
/// Every digest has an entry in the schedule, from genesis's through each
/// fork's and each blob-schedule entry's, since nothing but those epochs moves
/// [`compute_fork_digest`]. So a digest missing here belongs to another chain,
/// or to a schedule that differs from ours.
fn chunk_fork(schedule: &ForkSchedule, context: &[u8]) -> Option<ForkName> {
    let digest = context.try_into().ok()?;
    schedule.fork_for_digest(digest)
}

/// Read a block response: one `SignedBeaconBlock` per chunk, until the peer
/// closes.
///
/// The context bytes are read first, and say whether the payload is worth
/// reading: a digest no scheduled fork uses ends the stream there, and one that
/// is scheduled bounds the payload's length by its fork's blocks
/// ([`bounds::block`]), both before any of the payload is decompressed.
///
/// The fork a chunk decodes under comes from the **slot inside the payload**,
/// through the same [`decode::decode_block`] the gossip path uses, rather than
/// from the context bytes. The context bytes are then checked against the digest
/// that slot implies, which is a stronger test than using them as the decoder
/// key would be: it catches a peer whose `genesis_validators_root` or fork
/// schedule differs from ours, which is exactly what the digest exists to say
/// and is not otherwise visible until a signature fails.
///
/// A mismatch ends the stream rather than skipping the chunk. A peer past the
/// handshake already agreed with us about the *current* digest, so disagreeing
/// about a historical one means its schedule or its chain is not ours, and none
/// of what it sent is worth keeping. Both that and an unscheduled digest are
/// logged at `warn`, because the one way to reach either in good faith is a blob
/// schedule of ours that has fallen behind the network's.
///
/// `asked` is how many blocks the request asked for, and an answer of more is
/// refused. Reading stops at [`BLOCKS_RESPONSE_BYTE_BUDGET`].
pub async fn decode_blocks_response<T>(
    io: &mut T,
    protocol_label: &str,
    config: &Config,
    genesis_validators_root: Root,
    asked: usize,
) -> io::Result<ChunkedResponse<SignedBeaconBlock>>
where
    T: AsyncRead + Unpin + Send,
{
    let limits = ChunkLimits {
        has_context: true,
        // The deneb ceiling rather than the phase0 one, because it bounds what
        // *this* node asks for and nothing else opens one of these streams.
        max_chunks: asked.min(MAX_REQUEST_BLOCKS_DENEB as usize),
        max_bytes: Some(BLOCKS_RESPONSE_BYTE_BUDGET),
    };
    let schedule = ForkSchedule::new(config, genesis_validators_root);
    let bounds_for = |context: &[u8]| {
        let bounds = chunk_fork(&schedule, context).and_then(bounds::block);
        bounds.ok_or_else(|| {
            let peer_context = hex::encode(context);
            warn!(%peer_context, "Beacon block chunk names no scheduled fork digest");
            invalid(format!(
                "block chunk context {peer_context} is no scheduled fork digest"
            ))
        })
    };
    let decode_chunk = |context: &[u8], payload: &[u8]| {
        let block = decode::decode_block(config, payload)
            .map_err(|err| invalid(format!("beacon block chunk: {err}")))?;
        let expected = schedule.digest_at(block.slot() / preset::slots_per_epoch());
        if context != expected {
            warn!(
                slot = block.slot(),
                fork = %block.fork_name(),
                peer_context = %hex::encode(context),
                our_context = %hex::encode(expected),
                "Beacon block chunk names another fork digest"
            );
            return Err(invalid(format!(
                "block chunk context {} does not match {} for slot {}",
                hex::encode(context),
                hex::encode(expected),
                block.slot(),
            )));
        }
        Ok(block)
    };
    read_bounded_chunked_response(io, protocol_label, limits, bounds_for, decode_chunk).await
}

/// Write a data column sidecar response: one result code, one `ForkDigest` and
/// one payload per sidecar.
///
/// The counterpart of [`write_blocks_response`] for the two column protocols,
/// and the same shape apart from what is being encoded. Each sidecar is
/// encoded before its code byte goes out, so an oversized one is skipped
/// rather than leaving a SUCCESS byte on the wire with no payload behind it.
/// An empty response is a stream that just ends, which is the honest answer
/// for a request this node holds nothing for.
pub async fn write_data_column_sidecars_response<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    sidecars: &[DataColumnSidecar],
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    for sidecar in sidecars {
        let encoded = sidecar.to_ssz();
        if !fits_one_chunk(encoded.len()) {
            warn!(
                index = sidecar.index(),
                size = encoded.len(),
                "Skipping oversized data column sidecar in response"
            );
            continue;
        }
        // The sidecar's own epoch rather than the one this node runs on, so a
        // backfill labels each chunk with its own fork.
        let epoch = sidecar.slot() / preset::slots_per_epoch();
        let digest = compute_fork_digest(config, genesis_validators_root, epoch);
        write_success_chunk(io, label, &digest, encoded).await?;
    }
    Ok(())
}

/// How many rows of a stored column answer one blocking read takes at most:
/// what a batch holds in memory between its read and its chunks (a sidecar
/// is a cell, a commitment and a proof per blob, so tens to a few hundred
/// KiB), and how much a stream reads before the peer has taken any of it.
const STORED_COLUMN_BATCH_ROWS: usize = 16;

/// How many lookups one blocking read makes at most, hits and misses
/// together: what bounds the work of a batch that mostly misses (a peer
/// asking for columns this node never custodied).
const STORED_COLUMN_BATCH_LOOKUPS: usize = 128;

/// How many stored column answers may read from the store at once, across
/// every peer. Each batch takes one permit for its read and gives it back
/// before its chunks are written, so a slow peer holds none while it is being
/// written to, and however many streams are open, at most this many blocking
/// threads read columns: the rest of the blocking pool stays for everything
/// else that runs there.
const MAX_STORED_COLUMN_READERS: usize = 8;

static STORED_COLUMN_READERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_STORED_COLUMN_READERS)));

/// What one read of a stored column answer produced: the rows to send, in
/// order, and why the answer has to end after them, if it does.
struct StoredColumnBatch {
    rows: Vec<StoredDataColumn>,
    failure: Option<String>,
}

/// Write one of this node's own column answers (by range or by root), reading
/// the stored rows out of the store a bounded batch at a time.
///
/// The same chunks as [`write_data_column_sidecars_response`], without the
/// answer ever being in memory whole or a sidecar being re-encoded: a batch
/// holds at most [`STORED_COLUMN_BATCH_ROWS`] rows, and the next is read only
/// once the peer has taken this one. The context bytes come from the row's
/// slot, the block's own epoch, so an answer spanning a fork boundary labels
/// each chunk with its own fork, exactly as when the sidecar is in hand.
///
/// Each batch is read on the blocking pool, under one of
/// [`MAX_STORED_COLUMN_READERS`] permits: the reads are RocksDB point lookups
/// that may go to disk (a cold blob file) or run through a long stretch of
/// misses, and the stream's task is a Tokio worker that must not wait on
/// either. Every row is checked there before it is handed back
/// ([`StoredDataColumns::next_checked_batch`]): it must decode as its slot's
/// fork and name the slot, block root and column it is keyed under.
///
/// A row that fails to read, fails that check, or is too large for one chunk
/// ends the answer: the rows before it go out, then one `SERVER_ERROR` chunk,
/// the terminal error a responder may send after success chunks, and the
/// stream closes. The peer is told the answer stopped short instead of
/// reading an apparently complete one, and a corrupt row never goes out as a
/// `SUCCESS` chunk this node's score answers for. A column this node does not
/// hold is a miss, left out, as the protocols allow.
pub async fn write_stored_data_column_sidecars_response<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    answer: &mut StoredDataColumns,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    while !answer.is_exhausted() {
        let StoredColumnBatch { rows, failure } = read_stored_column_batch(answer).await;
        for row in rows {
            let epoch = row.slot / preset::slots_per_epoch();
            let digest = compute_fork_digest(config, genesis_validators_root, epoch);
            write_success_chunk(io, label, &digest, row.ssz).await?;
        }
        if let Some(failure) = failure {
            error!(%failure, "Failed to serve a stored data column sidecar; ending the answer");
            let message = error_message("failed to read data column sidecars");
            return write_error_chunk(io, label, ResponseCode::SERVER_ERROR, &message).await;
        }
    }
    Ok(())
}

/// Read and check the next batch of `answer` on the blocking pool, under a
/// [`STORED_COLUMN_READERS`] permit; see
/// [`write_stored_data_column_sidecars_response`]. An empty batch with no
/// failure is a run of misses: the caller asks again until `answer` is
/// exhausted.
async fn read_stored_column_batch(answer: &mut StoredDataColumns) -> StoredColumnBatch {
    let failed = |failure: String| StoredColumnBatch {
        rows: Vec::new(),
        failure: Some(failure),
    };
    let Ok(permit) = Arc::clone(&STORED_COLUMN_READERS).acquire_owned().await else {
        // Never closed; a closed one only means no read can be made.
        return failed("the column reader permits are closed".to_owned());
    };
    let mut rest = answer.take_remaining();
    let read = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut rows = Vec::new();
        let mut failure = None;
        for row in rest.next_checked_batch(STORED_COLUMN_BATCH_ROWS, STORED_COLUMN_BATCH_LOOKUPS) {
            match row {
                Ok(row) if fits_one_chunk(row.ssz.len()) => rows.push(row),
                Ok(row) => {
                    failure = Some(format!(
                        "the data column sidecar stored for column {} of block {} at slot {} is \
                         {} bytes, more than one chunk carries",
                        row.index,
                        row.root,
                        row.slot,
                        row.ssz.len()
                    ));
                    break;
                }
                Err(err) => {
                    failure = Some(err.to_string());
                    break;
                }
            }
        }
        (rest, StoredColumnBatch { rows, failure })
    })
    .await;
    match read {
        Ok((rest, batch)) => {
            // After a failure the answer ends whatever is left of it.
            if batch.failure.is_none() {
                *answer = rest;
            }
            batch
        }
        // `answer` stays the exhausted one `take_remaining` left behind.
        Err(err) => failed(format!("the column read task failed: {err}")),
    }
}

/// The most sidecar SSZ this node reads out of one answer, to either column
/// protocol, before it stops reading.
///
/// The count and each sidecar's own bound already hold an answer to what its
/// request can weigh, which is tens of megabytes for the columns most nodes
/// custody. A node custodying all 128 asks a peer for up to 16,384 sidecars,
/// and those at mainnet's highest blob count are 700 MB. Half a gibibyte holds
/// such a range at the blob target.
///
/// An answer past it is cut and reads as a short one, which nothing takes for
/// more than it is: the columns it did not bring are asked for by root, like
/// any a range answer leaves out. A by-root request of this node's asks for at
/// most 128 sidecars, far under the budget.
const COLUMNS_RESPONSE_BYTE_BUDGET: usize = 512 * 1024 * 1024;

/// Read a data column sidecar response: one `DataColumnSidecar` per chunk,
/// until the peer closes.
///
/// The counterpart of [`decode_blocks_response`]. A gloas sidecar carries no
/// header to read a slot from ahead of decoding, so the fork comes from the
/// chunk's context bytes instead ([`ForkSchedule::fork_for_digest`]), and
/// [`super::decode::decode_data_column_sidecar`] decodes by it. A digest no
/// scheduled fork uses, or one of a fork before fulu, which has no columns, ends
/// the stream like any other mismatch, with the payload unread; so does a
/// length outside what the fork's sidecars may weigh. The context
/// bytes are then checked against the digest the sidecar's own slot implies,
/// for the same reason a block chunk's are: it catches a peer whose
/// `genesis_validators_root` or fork schedule differs from ours, which a
/// signature failure would otherwise be the only way to notice. It also
/// catches a sidecar of one fork's shape sent under another's context.
///
/// A mismatch ends the stream rather than skipping the chunk, matching
/// [`decode_blocks_response`]: a peer that disagrees about a historical digest
/// after having agreed about the current one during the handshake is not
/// running our schedule, and nothing else it sent is worth keeping.
///
/// `asked` is how many sidecars the request asked for, and an answer of more
/// is refused. Reading stops at [`COLUMNS_RESPONSE_BYTE_BUDGET`].
pub async fn decode_data_column_sidecars_response<T>(
    io: &mut T,
    protocol_label: &str,
    config: &Config,
    genesis_validators_root: Root,
    asked: usize,
) -> io::Result<ChunkedResponse<DataColumnSidecar>>
where
    T: AsyncRead + Unpin + Send,
{
    decode_data_column_sidecars_response_within(
        io,
        protocol_label,
        config,
        genesis_validators_root,
        asked,
        COLUMNS_RESPONSE_BYTE_BUDGET,
    )
    .await
}

/// [`decode_data_column_sidecars_response`] under a byte budget of the
/// caller's choosing.
pub(crate) async fn decode_data_column_sidecars_response_within<T>(
    io: &mut T,
    protocol_label: &str,
    config: &Config,
    genesis_validators_root: Root,
    asked: usize,
    budget: usize,
) -> io::Result<ChunkedResponse<DataColumnSidecar>>
where
    T: AsyncRead + Unpin + Send,
{
    let limits = ChunkLimits {
        has_context: true,
        // The widest a single request can legitimately ask for, on either
        // column protocol; see `protocols::max_request_data_column_sidecars`.
        max_chunks: asked.min(protocols::max_request_data_column_sidecars() as usize),
        max_bytes: Some(budget),
    };
    let schedule = ForkSchedule::new(config, genesis_validators_root);
    // Neither bound is the decoder's to enforce. A gloas sidecar's lists are
    // progressive, with no limit in their type (EIP-7688). A fulu sidecar's are
    // limited, but at thousands of blobs: one carrying more than the blob
    // schedule allows cannot be valid, and refusing it keeps an answer of many
    // chunks to what a valid one can weigh.
    let fulu_bounds = bounds::fulu_data_column_sidecar(config);
    let gloas_bounds = bounds::gloas_data_column_sidecar(config);
    let fork_of = |context: &[u8]| {
        chunk_fork(&schedule, context).ok_or_else(|| {
            invalid(format!(
                "data column sidecar chunk context {} is no scheduled fork digest",
                hex::encode(context),
            ))
        })
    };
    let bounds_for = |context: &[u8]| match fork_of(context)? {
        ForkName::Fulu => Ok(fulu_bounds.clone()),
        // Heze changes nothing about a sidecar: its columns are gloas's.
        ForkName::Gloas | ForkName::Heze => Ok(gloas_bounds.clone()),
        fork @ (ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Lean) => Err(invalid(format!(
            "data column sidecar chunk context {} is a digest of {fork}, which has no columns",
            hex::encode(context),
        ))),
    };
    let decode_chunk = |context: &[u8], payload: &[u8]| {
        let sidecar = decode::decode_data_column_sidecar(fork_of(context)?, payload)
            .map_err(|err| invalid(format!("data column sidecar chunk: {err}")))?;
        let slot = sidecar.slot();
        let expected = schedule.digest_at(slot / preset::slots_per_epoch());
        if context != expected {
            warn!(
                slot,
                index = sidecar.index(),
                peer_context = %hex::encode(context),
                our_context = %hex::encode(expected),
                "Data column sidecar chunk names another fork digest"
            );
            return Err(invalid(format!(
                "data column sidecar chunk context {} does not match {} for slot {}",
                hex::encode(context),
                hex::encode(expected),
                slot,
            )));
        }
        Ok(sidecar)
    };
    read_bounded_chunked_response(io, protocol_label, limits, bounds_for, decode_chunk).await
}

pub(crate) use crate::req_resp::encoding::fits_one_chunk;

/// Write one envelope chunk: the result code, the `ForkDigest` of the epoch
/// `slot` is in, and the envelope's SSZ.
///
/// The spec keys the context epoch off the block the envelope fulfills, so
/// `slot` is that block's.
async fn write_execution_payload_envelope_chunk<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    slot: u64,
    encoded: Vec<u8>,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    let epoch = slot / preset::slots_per_epoch();
    let digest = compute_fork_digest(config, genesis_validators_root, epoch);
    write_success_chunk(io, label, &digest, encoded).await
}

/// Write an envelope response: one result code, one `ForkDigest` and one
/// payload per envelope.
///
/// The counterpart of [`write_blocks_response`]. An envelope carries no slot
/// of its own for the context epoch, but `verify_execution_payload_envelope`
/// pins `payload.slot_number` to its block's slot, so a stored envelope's
/// `slot_number` is the block's slot.
pub async fn write_execution_payload_envelopes_response<T>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    envelopes: &[SignedExecutionPayloadEnvelope],
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    for envelope in envelopes {
        let encoded = envelope.to_ssz();
        let slot = envelope.payload().slot_number;
        if !fits_one_chunk(encoded.len()) {
            warn!(
                slot,
                size = encoded.len(),
                "Skipping oversized execution payload envelope in response"
            );
            continue;
        }
        write_execution_payload_envelope_chunk(
            io,
            label,
            config,
            genesis_validators_root,
            slot,
            encoded,
        )
        .await?;
    }
    Ok(())
}

/// How many stored envelope answers may read an envelope from the store at
/// once, across every peer, as [`MAX_STORED_BLOCK_READERS`] is for blocks. A
/// read gives its permit back before its chunk is written.
const MAX_STORED_ENVELOPE_READERS: usize = 8;

static STORED_ENVELOPE_READERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_STORED_ENVELOPE_READERS)));

/// The next envelope of `answer`, as `next` reads it, and the rest of the
/// answer: read on the blocking pool under a [`STORED_ENVELOPE_READERS`]
/// permit. `None` once `next` gives none, or when the read panicked, which ends
/// the answer where it is as a row that fails to read does.
async fn read_next_stored_envelope<A: Send + 'static>(
    mut answer: A,
    next: fn(&mut A) -> Option<StoredEnvelope>,
) -> Option<(A, StoredEnvelope)> {
    // Never closed; a closed one only means no read can be made.
    let permit = Arc::clone(&STORED_ENVELOPE_READERS)
        .acquire_owned()
        .await
        .ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let envelope = next(&mut answer)?;
        Some((answer, envelope))
    })
    .await
    .inspect_err(|err| error!(%err, "The envelope read task failed; ending the answer"))
    .ok()
    .flatten()
}

/// Write one of this node's own envelope answers (by range or by root),
/// reading each envelope out of the store just before its chunk goes out.
///
/// Same chunks as [`write_execution_payload_envelopes_response`], without the
/// answer ever being in memory whole: one envelope is held at a time, and the
/// next is read only once the peer has taken this one. Which envelopes there
/// are, and where the answer stops, is [`EnvelopeAnswer`]'s business. The
/// rows go out as stored, decoded as a check but never re-encoded.
///
/// Each read runs on the blocking pool, under one of
/// [`MAX_STORED_ENVELOPE_READERS`] permits, as a block answer's do: it is a
/// RocksDB point read that may go to disk, then a decode of up to ten
/// megabytes, and a peer may have an answer open on every stream it is
/// allowed. One read may pass over many blocks that have no envelope to send
/// before it finds one that does.
pub async fn write_stored_envelopes_response<T, I>(
    io: &mut T,
    label: &'static str,
    config: &Config,
    genesis_validators_root: Root,
    answer: &EnvelopeAnswer<I>,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
    I: Iterator<Item = Result<StoredEnvelope, ethlambda_storage::Error>> + Clone + Send + 'static,
{
    // The plan alone, not the envelopes: each read takes it along and hands it
    // back.
    let mut unread = answer.clone();
    while unread.remaining() > 0 {
        let read = read_next_stored_envelope(unread, EnvelopeAnswer::next_envelope).await;
        let Some((rest, envelope)) = read else {
            break;
        };
        unread = rest;
        write_execution_payload_envelope_chunk(
            io,
            label,
            config,
            genesis_validators_root,
            envelope.slot,
            envelope.ssz,
        )
        .await?;
    }
    Ok(())
}

/// Whether `fork` has execution payload envelopes: gloas and every beacon fork
/// after it, which the schedule's digests can name. Lean is not on the beacon
/// timeline, though it sorts after every beacon fork.
fn carries_envelopes(fork: ForkName) -> bool {
    fork >= ForkName::Gloas && fork != ForkName::Lean
}

/// Read an envelope response: one `SignedExecutionPayloadEnvelope` per chunk,
/// until the peer closes.
///
/// The counterpart of [`decode_data_column_sidecars_response`]: the fork comes
/// from the context bytes, and a digest no scheduled fork uses ends the stream.
/// Envelopes exist only from gloas on, so the digest of an earlier fork is
/// refused too ([`carries_envelopes`]), both with the payload unread, as is a
/// length no envelope has ([`bounds::execution_payload_envelope`]).
/// The context is then checked against the digest the payload's own
/// `slot_number` implies.
///
/// `asked` is how many envelopes the request asked for, and an answer of more
/// is refused: a peer asked for one could otherwise send
/// `MAX_REQUEST_PAYLOADS`. Reading stops too once
/// [`ENVELOPE_RESPONSE_BYTE_BUDGET`] of envelopes has been read: that many
/// chunks of `MAX_PAYLOAD_SIZE` are over a gigabyte held until the stream ends.
/// What was read is then returned as the answer, and the rest of the peer's is
/// left unread.
pub async fn decode_execution_payload_envelopes_response<T>(
    io: &mut T,
    protocol_label: &str,
    config: &Config,
    genesis_validators_root: Root,
    asked: usize,
) -> io::Result<ChunkedResponse<SignedExecutionPayloadEnvelope>>
where
    T: AsyncRead + Unpin + Send,
{
    decode_execution_payload_envelopes_response_within(
        io,
        protocol_label,
        config,
        genesis_validators_root,
        asked,
        ENVELOPE_RESPONSE_BYTE_BUDGET,
    )
    .await
}

/// [`decode_execution_payload_envelopes_response`] under a byte budget of the
/// caller's choosing.
pub(crate) async fn decode_execution_payload_envelopes_response_within<T>(
    io: &mut T,
    protocol_label: &str,
    config: &Config,
    genesis_validators_root: Root,
    asked: usize,
    budget: usize,
) -> io::Result<ChunkedResponse<SignedExecutionPayloadEnvelope>>
where
    T: AsyncRead + Unpin + Send,
{
    let limits = ChunkLimits {
        has_context: true,
        max_chunks: asked.min(protocols::MAX_REQUEST_PAYLOADS as usize),
        max_bytes: Some(budget),
    };
    let schedule = ForkSchedule::new(config, genesis_validators_root);
    // The context names the container: gloas's envelope or heze's. The check
    // below then holds it to the payload's own slot, so an envelope cannot
    // arrive as the other fork's.
    let envelope_fork = |context: &[u8]| {
        chunk_fork(&schedule, context)
            .filter(|fork| carries_envelopes(*fork))
            .ok_or_else(|| {
                invalid(format!(
                    "execution payload envelope chunk context {} is not a gloas-or-later fork digest",
                    hex::encode(context),
                ))
            })
    };
    let bounds_for =
        |context: &[u8]| envelope_fork(context).map(bounds::execution_payload_envelope);
    let decode_chunk = |context: &[u8], payload: &[u8]| {
        let envelope =
            SignedExecutionPayloadEnvelope::from_ssz(envelope_fork(context)?, payload)
                .map_err(|err| invalid(format!("execution payload envelope chunk: {err:?}")))?;
        let slot = envelope.payload().slot_number;
        let expected = schedule.digest_at(slot / preset::slots_per_epoch());
        if context != expected {
            warn!(
                slot,
                peer_context = %hex::encode(context),
                our_context = %hex::encode(expected),
                "Execution payload envelope chunk names another fork digest"
            );
            return Err(invalid(format!(
                "execution payload envelope chunk context {} does not match {} for slot {}",
                hex::encode(context),
                hex::encode(expected),
                slot,
            )));
        }
        Ok(envelope)
    };
    read_bounded_chunked_response(io, protocol_label, limits, bounds_for, decode_chunk).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// What one read of the answers below saw.
    struct Watched {
        left: usize,
        reading: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        task_thread: std::thread::ThreadId,
    }

    fn watched_read(answer: &mut Watched) -> Option<StoredEnvelope> {
        assert_ne!(
            std::thread::current().id(),
            answer.task_thread,
            "read on the thread the stream's task runs on"
        );
        let reading = answer.reading.fetch_add(1, Ordering::SeqCst) + 1;
        answer.peak.fetch_max(reading, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(2));
        answer.reading.fetch_sub(1, Ordering::SeqCst);
        answer.left = answer.left.checked_sub(1)?;
        Some(StoredEnvelope {
            slot: answer.left as u64,
            ssz: Vec::new(),
        })
    }

    /// Envelope answers are read off the task that writes them, however many
    /// are open at most [`MAX_STORED_ENVELOPE_READERS`] at a time, and each
    /// still gives its envelopes in order to the end. The runtime has the one
    /// thread, so a read on a task would be on this one.
    #[tokio::test]
    async fn stored_envelopes_are_read_on_the_blocking_pool_a_few_at_a_time() {
        let reading = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let task_thread = std::thread::current().id();
        let answers = (0..4 * MAX_STORED_ENVELOPE_READERS).map(|_| {
            let mut answer = Watched {
                left: 3,
                reading: Arc::clone(&reading),
                peak: Arc::clone(&peak),
                task_thread,
            };
            async move {
                let mut slots = Vec::new();
                while let Some((rest, envelope)) =
                    read_next_stored_envelope(answer, watched_read).await
                {
                    slots.push(envelope.slot);
                    answer = rest;
                }
                slots
            }
        });
        for slots in futures::future::join_all(answers).await {
            assert_eq!(slots, [2, 1, 0]);
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(
            (2..=MAX_STORED_ENVELOPE_READERS).contains(&peak),
            "{peak} at once"
        );
    }

    /// A read that panics ends its answer and gives its permit back.
    #[tokio::test]
    async fn a_panicking_envelope_read_ends_its_answer_and_frees_its_permit() {
        for _ in 0..2 * MAX_STORED_ENVELOPE_READERS {
            let read = read_next_stored_envelope((), |()| panic!("a read that panics"));
            let read = tokio::time::timeout(Duration::from_secs(10), read).await;
            assert!(read.expect("a permit is free").is_none());
        }
    }
}

/// Test fixtures shared by the codec and handler tests.
#[cfg(test)]
pub(crate) mod test_support {
    use ethlambda_types::beacon::containers::gloas::{ExecutionPayload, ExecutionPayloadEnvelope};
    use ethlambda_types::beacon::containers::{SignedExecutionPayloadEnvelope, gloas, heze};
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::{ExecutionBlockHash, Root};

    /// [`gloas_envelope`], as the fork-tagged type the wire code carries.
    pub(crate) fn envelope(
        beacon_block_root: Root,
        slot: u64,
        block_hash: ExecutionBlockHash,
    ) -> SignedExecutionPayloadEnvelope {
        gloas_envelope(beacon_block_root, slot, block_hash).into()
    }

    /// The same envelope as [`envelope`]'s, as heze's container: the payload
    /// and the names are gloas's, the (empty) execution requests heze's.
    pub(crate) fn heze_envelope(
        beacon_block_root: Root,
        slot: u64,
        block_hash: ExecutionBlockHash,
    ) -> SignedExecutionPayloadEnvelope {
        let gloas = gloas_envelope(beacon_block_root, slot, block_hash);
        heze::SignedExecutionPayloadEnvelope {
            message: heze::ExecutionPayloadEnvelope {
                payload: gloas.message.payload,
                execution_requests: gloas.message.execution_requests.into(),
                builder_index: gloas.message.builder_index,
                beacon_block_root: gloas.message.beacon_block_root,
                parent_beacon_block_root: gloas.message.parent_beacon_block_root,
            },
            signature: gloas.signature,
        }
        .into()
    }

    /// An otherwise-empty gloas envelope for the block `beacon_block_root` at
    /// `slot`, revealing the payload `block_hash`.
    pub(crate) fn gloas_envelope(
        beacon_block_root: Root,
        slot: u64,
        block_hash: ExecutionBlockHash,
    ) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash,
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: slot,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root,
                parent_beacon_block_root: Root::ZERO,
            },
            signature: Default::default(),
        }
    }
}
