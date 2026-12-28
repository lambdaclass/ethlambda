use std::io;

use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use snap::read::FrameEncoder;
use tracing::debug;

use super::bounds::SizeBounds;
use super::messages::{ErrorMessage, ResponseCode};
use crate::metrics;

pub const MAX_PAYLOAD_SIZE: usize = 10 * 1024 * 1024; // 10 MB

/// An `InvalidData` error, which is what every decode failure on this path is.
///
/// Shared with `lean::encoding` and `beacon::encoding`, which produce the same
/// error for the same reason.
pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/p2p-interface.md#max_message_size
pub const MAX_COMPRESSED_PAYLOAD_SIZE: usize = 32 + MAX_PAYLOAD_SIZE + MAX_PAYLOAD_SIZE / 6 + 1024; // ~12 MB

/// `max_compressed_len(n)`: the most bytes the snappy frames of an `n`-byte
/// payload may take on the wire.
///
/// phase0's `p2p-interface.md` (Encoding strategies): "A reader MUST NOT read
/// more than `max_compressed_len(n)` bytes after reading the SSZ length-prefix
/// `n` from the header." The bound covers everything the frames hold: stream
/// identifiers, chunk headers, checksums, skippable chunks and data. It
/// excludes only what surrounds them: the varint length prefix, a response's
/// result code and its context bytes.
pub const fn max_compressed_len(n: usize) -> usize {
    32_usize.saturating_add(n).saturating_add(n / 6)
}

/// The most bytes an error chunk's `ErrorMessage` may hold: phase0 defines it
/// as a `List[Byte]` with `LIMIT = 256`.
const MAX_ERROR_MESSAGE_SIZE: usize = 256;

/// The chunk the snappy framing format requires first in every stream: type
/// `0xff`, a 3-byte little-endian length of 6, then `sNaPpY`.
const STREAM_IDENTIFIER: [u8; 10] = [0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];

/// A chunk's type byte and 3-byte little-endian body length.
const CHUNK_HEADER_LEN: usize = 4;

/// The snappy framing format's chunk types this reader acts on. Types
/// `0x02..=0x7f` are reserved and unskippable, `0x80..=0xfe` reserved and
/// skippable (`0xfe` is padding).
const COMPRESSED_DATA_CHUNK: u8 = 0x00;
const UNCOMPRESSED_DATA_CHUNK: u8 = 0x01;
const STREAM_IDENTIFIER_CHUNK: u8 = 0xff;

/// The masked CRC-32C every data chunk starts with.
const CHECKSUM_LEN: usize = 4;

/// The most uncompressed bytes one data chunk may hold, by the snappy framing
/// format.
const MAX_CHUNK_DATA_LEN: usize = 65_536;

/// Whether an SSZ payload of `size` bytes is one this node sends as a
/// response chunk: at most `MAX_PAYLOAD_SIZE`, the most
/// [`decode_payload_within`] accepts of any type.
///
/// The bound is on the uncompressed SSZ alone. The result code, the context
/// bytes and the varint length prefix are outside it, and the snappy framing
/// of a full `MAX_PAYLOAD_SIZE` payload, incompressible or not, fits
/// [`MAX_COMPRESSED_PAYLOAD_SIZE`] with room to spare (a stream identifier
/// plus eight bytes per 64 KiB chunk). A writer cutting below this would
/// leave a protocol-sized item out of an answer that otherwise looks
/// complete, so every response writer asks this and nothing else.
pub fn fits_one_chunk(size: usize) -> bool {
    size <= MAX_PAYLOAD_SIZE
}

/// Decoded payload together with the size of its on-wire snappy-compressed
/// bytes (excluding the varint length prefix).
///
/// `compressed_size` excludes the varint length prefix and covers only the
/// snappy frame for this payload.
pub struct DecodedPayload {
    pub uncompressed: Vec<u8>,
    pub compressed_size: usize,
}

/// Decode a payload of any type, so of any size up to `MAX_PAYLOAD_SIZE`. For
/// tests of the framing itself; a reader knows what it asked for, and bounds
/// the payload by it through [`decode_payload_within`].
#[cfg(test)]
pub(crate) async fn decode_payload<T>(io: &mut T) -> io::Result<DecodedPayload>
where
    T: AsyncRead + Unpin + Send,
{
    decode_payload_within(io, 0..=MAX_PAYLOAD_SIZE).await
}

/// Decode a varint-prefixed, snappy-compressed SSZ payload from an async
/// reader, when it decompresses to a size within `bounds`.
///
/// `bounds` are those of the payload's SSZ type (see [`super::bounds`]), and
/// `MAX_PAYLOAD_SIZE` applies whatever they say. The length prefix is refused
/// outside them before a byte of the frame is read, and the frame is then held
/// to [`max_compressed_len`] of the length the prefix declares, so a peer
/// cannot have more read or decompressed than the type it was asked for holds.
pub(crate) async fn decode_payload_within<T>(
    io: &mut T,
    bounds: SizeBounds,
) -> io::Result<DecodedPayload>
where
    T: AsyncRead + Unpin + Send,
{
    let size = read_length_prefix(io, &bounds).await?;
    let (uncompressed, compressed_size) = read_snappy_frame(io, size).await?;

    Ok(DecodedPayload {
        uncompressed,
        compressed_size,
    })
}

/// Read a payload's length prefix: an unsigned protobuf varint, which phase0's
/// `p2p-interface.md` says "SHOULD be minimally encoded" and "MUST not exceed
/// 10 bytes in length, which is sufficient to represent any `Uint64` value".
///
/// Decoded into a `u64`, the full range phase0 requires, and only in its
/// minimal encoding. The value must lie within `bounds` and not exceed
/// `MAX_PAYLOAD_SIZE`, checked on all 64 bits before it is narrowed to a
/// `usize`.
async fn read_length_prefix<T>(io: &mut T, bounds: &SizeBounds) -> io::Result<usize>
where
    T: AsyncRead + Unpin + Send,
{
    let min_len = *bounds.start();
    let max_len = (*bounds.end()).min(MAX_PAYLOAD_SIZE);
    let mut buf = [0_u8; MAX_VARINT64_LEN];

    for i in 0..MAX_VARINT64_LEN {
        io.read_exact(&mut buf[i..=i]).await?;

        if buf[i] & 0x80 == 0 {
            let (size, _) = decode_canonical_varint(&buf[..=i])?;
            if size > max_len as u64 {
                return Err(invalid(format!(
                    "message size {size} exceeds the {max_len} bytes allowed"
                )));
            }
            if size < min_len as u64 {
                return Err(invalid(format!(
                    "message size {size} is below the {min_len} bytes its type needs"
                )));
            }
            return usize::try_from(size).map_err(|_| invalid("message size does not fit usize"));
        }
    }

    Err(invalid("message size prefix is longer than 10 bytes"))
}

/// Read the snappy frames of one payload that decompresses to exactly
/// `expected_uncompressed_size` bytes, returning the payload and the number of
/// frame bytes read.
///
/// Parsed chunk by chunk under the snappy framing format: the first chunk must
/// be the stream identifier; data chunks are checked against their masked
/// CRC-32C and may hold at most [`MAX_CHUNK_DATA_LEN`] bytes; further stream
/// identifiers and skippable chunks may follow the first; reserved
/// unskippable types are refused. Every chunk counts against
/// [`max_compressed_len`] of the declared size, its header before it is read
/// and its body before that is. Reading stops as soon as the declared size is
/// reached, so a following payload on the same stream is left unread; an
/// empty payload is its stream identifier alone.
async fn read_snappy_frame<T>(
    io: &mut T,
    expected_uncompressed_size: usize,
) -> io::Result<(Vec<u8>, usize)>
where
    T: AsyncRead + Unpin + Send,
{
    let mut frame = FrameBudget {
        limit: max_compressed_len(expected_uncompressed_size),
        consumed: 0,
    };

    let (chunk_type, chunk_len) = frame.read_chunk_header(io).await?;
    if chunk_type != STREAM_IDENTIFIER_CHUNK {
        return Err(invalid(
            "snappy frame does not start with a stream identifier",
        ));
    }
    read_stream_identifier(io, chunk_len).await?;

    // Both buffers grow with bytes that arrived or decompressed, never with
    // a length a peer declared: the length prefix and each chunk header are
    // the peer's claims, and a buffer sized on them would be committed before
    // a byte of it is shown to exist. A data chunk's own claim sizes nothing
    // either: the decoder's scratch block is `MAX_CHUNK_DATA_LEN` bytes
    // whatever the chunk declares.
    let mut uncompressed = Vec::new();
    let mut chunk = Vec::new();
    let mut decoder = DataChunkDecoder::default();

    while uncompressed.len() < expected_uncompressed_size {
        let (chunk_type, chunk_len) = frame.read_chunk_header(io).await?;
        match chunk_type {
            COMPRESSED_DATA_CHUNK | UNCOMPRESSED_DATA_CHUNK => {
                if chunk_type == UNCOMPRESSED_DATA_CHUNK
                    && chunk_len > CHECKSUM_LEN + MAX_CHUNK_DATA_LEN
                {
                    return Err(invalid("snappy chunk holds more than 65536 bytes"));
                }
                read_chunk_body(io, chunk_len, &mut chunk).await?;
                let remaining = expected_uncompressed_size - uncompressed.len();
                let data = decoder.decode(chunk_type, &chunk, remaining)?;
                uncompressed.extend_from_slice(data);
            }
            STREAM_IDENTIFIER_CHUNK => read_stream_identifier(io, chunk_len).await?,
            0x02..=0x7f => return Err(invalid("reserved unskippable snappy chunk type")),
            0x80..=0xfe => skip_chunk_body(io, chunk_len).await?,
        }
    }

    // Growing by doubling can leave up to twice the payload's size reserved,
    // and the payload is held well past this function (a range answer keeps
    // every chunk until it is handed over): give the slack back.
    uncompressed.shrink_to_fit();

    Ok((uncompressed, frame.consumed))
}

/// Decodes a payload's data chunks one at a time, apart from the payload they
/// add up to: a chunk's data is handed back only once it decompressed to the
/// length it declared and matched its checksum, so a forged chunk never makes
/// the payload's own buffer grow.
#[derive(Default)]
struct DataChunkDecoder {
    snappy: snap::raw::Decoder,
    /// Where compressed chunks are decompressed, reused from one to the next:
    /// empty until the first of them, then exactly [`MAX_CHUNK_DATA_LEN`]
    /// bytes, the most any may hold. Allocated whole rather than grown to
    /// each chunk's size, since a `Vec` grows by doubling, and one that held
    /// 40000 bytes would take 80000 for a chunk of 50000.
    block: Vec<u8>,
}

impl DataChunkDecoder {
    /// The data of one data chunk: `chunk_type` says whether it is compressed,
    /// and `body` is its checksum then its data. It may hold at most
    /// `remaining` bytes, what the payload still has to fill.
    fn decode<'a>(
        &'a mut self,
        chunk_type: u8,
        body: &'a [u8],
        remaining: usize,
    ) -> io::Result<&'a [u8]> {
        let (checksum, data) = body
            .split_first_chunk::<CHECKSUM_LEN>()
            .ok_or_else(|| invalid("snappy data chunk is shorter than its checksum"))?;

        let data = if chunk_type == COMPRESSED_DATA_CHUNK {
            let data_len = raw_block_len(data)?;
            check_chunk_data_len(data_len, remaining)?;
            if self.block.is_empty() {
                self.block = vec![0; MAX_CHUNK_DATA_LEN];
            }
            let block = &mut self.block[..data_len];
            let written = self
                .snappy
                .decompress(data, block)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            if written != data_len {
                return Err(invalid(
                    "snappy chunk decompressed to less than its declared length",
                ));
            }
            &*block
        } else {
            check_chunk_data_len(data.len(), remaining)?;
            data
        };

        if masked_crc32c(data) != u32::from_le_bytes(*checksum) {
            return Err(invalid("snappy chunk checksum does not match its data"));
        }
        Ok(data)
    }
}

/// The uncompressed length a raw snappy block, the data of a compressed chunk,
/// declares in its preamble.
///
/// The snappy format's section 1 stores it as a little-endian varint of a
/// length up to 2^32 - 1, for which five bytes are enough, so a preamble that
/// runs longer or a larger value is refused. The format does not ask for the
/// shortest encoding, unlike the payload's own length prefix
/// ([`read_length_prefix`]): `81 00` is a valid preamble for a length of 1.
/// Read here because `snap` reads the preamble as a `u64`, up to ten bytes.
fn raw_block_len(block: &[u8]) -> io::Result<usize> {
    let mut len = 0_u64;
    for (i, &byte) in block.iter().take(MAX_VARINT_LEN).enumerate() {
        len |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return u32::try_from(len)
                .map(|len| len as usize)
                .map_err(|_| invalid("snappy block length does not fit 32 bits"));
        }
    }
    Err(invalid(
        "snappy block length is unterminated or longer than 5 bytes",
    ))
}

/// The frame bytes one payload may still take, out of
/// [`max_compressed_len`] of its declared size.
struct FrameBudget {
    limit: usize,
    /// Frame bytes read or committed to so far; never above `limit`.
    consumed: usize,
}

impl FrameBudget {
    /// Read a chunk header once its four bytes fit what is left, and return
    /// its type and body length once the body fits too. Both are counted as
    /// read from then on.
    async fn read_chunk_header<T>(&mut self, io: &mut T) -> io::Result<(u8, usize)>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.take(CHUNK_HEADER_LEN)?;
        let mut header = [0_u8; CHUNK_HEADER_LEN];
        io.read_exact(&mut header).await?;
        let chunk_len = u32::from_le_bytes([header[1], header[2], header[3], 0]) as usize;
        self.take(chunk_len)?;
        Ok((header[0], chunk_len))
    }

    fn take(&mut self, len: usize) -> io::Result<()> {
        if len > self.limit - self.consumed {
            return Err(invalid("compressed message size exceeds maximum allowed"));
        }
        self.consumed += len;
        Ok(())
    }
}

/// Read and check a stream identifier chunk's body, its header already read.
async fn read_stream_identifier<T>(io: &mut T, chunk_len: usize) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    let expected = &STREAM_IDENTIFIER[CHUNK_HEADER_LEN..];
    if chunk_len != expected.len() {
        return Err(invalid("snappy stream identifier has the wrong length"));
    }
    let mut body = [0_u8; STREAM_IDENTIFIER.len() - CHUNK_HEADER_LEN];
    io.read_exact(&mut body).await?;
    if body != expected {
        return Err(invalid("snappy stream identifier is malformed"));
    }
    Ok(())
}

/// Read a chunk body into `chunk`, replacing what it held, growing it with the
/// bytes that arrive rather than with the length the header declares.
async fn read_chunk_body<T>(io: &mut T, chunk_len: usize, chunk: &mut Vec<u8>) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    chunk.clear();
    let received = (&mut *io).take(chunk_len as u64).read_to_end(chunk).await?;
    if received < chunk_len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snappy chunk ended before its declared length",
        ));
    }
    Ok(())
}

/// Read past a skippable chunk's body through a small fixed buffer, so a
/// chunk of any length the budget allows costs no more memory than that.
async fn skip_chunk_body<T>(io: &mut T, mut chunk_len: usize) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    let mut scratch = [0_u8; 4096];
    while chunk_len > 0 {
        let step = chunk_len.min(scratch.len());
        io.read_exact(&mut scratch[..step]).await?;
        chunk_len -= step;
    }
    Ok(())
}

/// A data chunk may hold at most [`MAX_CHUNK_DATA_LEN`] bytes, and no more
/// than the payload still has to fill.
fn check_chunk_data_len(data_len: usize, remaining: usize) -> io::Result<()> {
    if data_len > MAX_CHUNK_DATA_LEN {
        return Err(invalid("snappy chunk holds more than 65536 bytes"));
    }
    if data_len > remaining {
        return Err(invalid("snappy frame decompresses past its declared size"));
    }
    Ok(())
}

/// The checksum the snappy framing format stores in every data chunk: the
/// CRC-32C (Castagnoli) of the chunk's uncompressed data, rotated right by 15
/// bits, plus `0xa282ead8`.
fn masked_crc32c(data: &[u8]) -> u32 {
    crc32c(data).rotate_right(15).wrapping_add(0xa282_ead8)
}

/// CRC-32C (Castagnoli, reflected polynomial `0x82f63b78`), eight bytes at a
/// time over [`CRC32C_TABLES`].
fn crc32c(data: &[u8]) -> u32 {
    let tables = &CRC32C_TABLES;
    let mut crc = !0_u32;
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let low = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ crc;
        crc = tables[7][(low & 0xff) as usize]
            ^ tables[6][((low >> 8) & 0xff) as usize]
            ^ tables[5][((low >> 16) & 0xff) as usize]
            ^ tables[4][(low >> 24) as usize]
            ^ tables[3][usize::from(word[4])]
            ^ tables[2][usize::from(word[5])]
            ^ tables[1][usize::from(word[6])]
            ^ tables[0][usize::from(word[7])];
    }
    for &byte in words.remainder() {
        crc = (crc >> 8) ^ tables[0][((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    !crc
}

/// Slicing-by-8 tables for [`crc32c`]: `[0]` is the byte-at-a-time table, and
/// `[k][i]` is the CRC of byte `i` followed by `k` zero bytes.
const CRC32C_TABLES: [[u32; 256]; 8] = crc32c_tables();

const fn crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0_u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut k = 1;
        while k < 8 {
            let previous = tables[k - 1][i];
            tables[k][i] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            k += 1;
        }
        i += 1;
    }
    tables
}

/// The width of a `<context-bytes>` field.
///
/// One value rather than a per-protocol number, because `ForkDigest`-context is
/// the only context shape either chain uses: "A fixed-width 4 byte
/// `<context-bytes>`, set to the `ForkDigest` matching the chunk". The spec does
/// leave the field "defined per req-resp method", so a method that ever defines
/// a different one would need more than [`ChunkLimits::has_context`] can say.
pub const FORK_DIGEST_CONTEXT_LEN: usize = 4;

/// The most block SSZ this node reads out of one answer, on any of the four
/// block protocols, before it stops reading.
///
/// By count alone an answer may hold `MAX_REQUEST_BLOCKS_DENEB` (128) beacon
/// blocks, or `MAX_REQUEST_BLOCKS` (1024) lean ones, of `MAX_PAYLOAD_SIZE`
/// each: over a gigabyte, or ten, held until the stream ends, for which a peer
/// sends about a twentieth of that, snappy's best ratio. This leaves a full
/// range of beacon blocks a mebibyte each, several times what a mainnet block
/// weighs.
///
/// A valid range can still weigh more, blocks being allowed to reach
/// `MAX_PAYLOAD_SIZE`, so an answer over the budget is cut and not refused.
/// Range sync reads a block answer's missing slots as empty ones, so it takes a
/// cut answer as covering the slots up to its last block alone
/// (`last_slot_answered` in `req_resp::handlers`).
pub const BLOCKS_RESPONSE_BYTE_BUDGET: usize = 128 * 1024 * 1024;

/// What a chunked response is allowed to look like, on the two axes the two
/// chains disagree about.
pub struct ChunkLimits {
    /// Whether a successful chunk carries a [`FORK_DIGEST_CONTEXT_LEN`]-byte
    /// `ForkDigest` before its payload. False on every lean protocol, true on
    /// beacon's block and data-column-sidecar protocols.
    pub has_context: bool,
    /// The most chunks a peer may send before the answer is refused.
    ///
    /// The loop reads until the peer closes, so without this a peer can stream
    /// chunks for as long as the stream lives and every one of them is held in
    /// memory. Set to the most items the request asked for, or to the
    /// protocol's own request ceiling where that is lower: a peer sending more
    /// than was asked for is not answering the request.
    pub max_chunks: usize,
    /// The payload bytes, uncompressed, after which no further chunk is read,
    /// or `None` to read until the peer closes or `max_chunks` is passed.
    ///
    /// Unlike `max_chunks` this is not a refusal: reading stops and what was
    /// read is the answer, so the caller sees a short answer and can ask for
    /// the rest. It is for a protocol whose chunks are large enough that
    /// `max_chunks` of them is more than should be held at once. The chunk
    /// that crosses the limit is kept, so the first chunk always is, and an
    /// answer holds less than one chunk more than this.
    pub max_bytes: Option<usize>,
}

/// What a chunked response read to: the items of its success chunks, and the
/// first error chunk, if the peer sent one.
#[derive(Debug)]
pub struct ChunkedResponse<V> {
    /// The decoded success chunks, in order.
    pub items: Vec<V>,
    /// The first chunk with a non-success result code. The spec has a
    /// responder close the stream after one, so it says the answer stopped
    /// there: whatever was asked for past the items before it was not served.
    pub error: Option<ErrorChunk>,
}

/// An error chunk: its result code and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorChunk {
    pub code: ResponseCode,
    pub message: ErrorMessage,
}

/// Read a response that is one chunk per item, until the peer closes.
///
/// Both chains' block responses have this shape, and the framing around them is
/// identical down to which byte comes first, so the loop lives here and each
/// chain supplies only what genuinely differs: its [`ChunkLimits`], and how a
/// chunk body becomes a value.
///
/// `response_chunk ::= <result> | <context-bytes> | <encoding-dependent-header>
/// | <encoded-payload>`. The context bytes are read only after a SUCCESS code,
/// because the spec leaves them empty on an error chunk, and `decode` is handed
/// whatever was read, empty slice included.
///
/// A chunk with a non-success code ends the response: phase0's
/// `p2p-interface.md` has a requester read "until either: An error result is
/// received in one of the chunks (the error payload MAY be read before
/// stopping)", or the responder closes the stream. Its `ErrorMessage` is read,
/// held to its own 256-byte bound, and returned beside the items before it
/// ([`ChunkedResponse::error`]), and nothing after it is read: the caller
/// decides what an answer that stopped on an error means. Block, column and
/// envelope answers all become an error response whatever came before the
/// error, since an answer that ends in `SERVER_ERROR` did not serve its tail
/// and must not read as one whose last slots, or columns, were empty. The
/// stream otherwise ends at EOF, or once `max_bytes` of payload have been
/// read, which leaves the rest of the peer's answer unread. `Err` on an I/O
/// error other than `UnexpectedEof`, on more than `max_chunks` chunks, on an
/// error chunk whose message cannot be read, or when `decode` refuses one, in
/// which case nothing read so far is returned: a peer that mis-encodes one
/// chunk has not shown itself trustworthy about the others.
///
/// A payload may be any size up to `MAX_PAYLOAD_SIZE`. A protocol whose context
/// bytes narrow that reads through [`read_bounded_chunked_response`].
pub async fn read_chunked_response<T, V, F>(
    io: &mut T,
    protocol_label: &str,
    limits: ChunkLimits,
    decode: F,
) -> io::Result<ChunkedResponse<V>>
where
    T: AsyncRead + Unpin + Send,
    F: Fn(&[u8], &[u8]) -> io::Result<V>,
{
    let any_size = |_: &[u8]| Ok(0..=MAX_PAYLOAD_SIZE);
    read_bounded_chunked_response(io, protocol_label, limits, any_size, decode).await
}

/// [`read_chunked_response`] for a protocol whose context bytes say how large a
/// payload may be.
///
/// `bounds_for` is handed a success chunk's context bytes as soon as they are
/// read, and answers with the size bounds of the payload they announce. Its
/// `Err` ends the response as one from `decode` does, with the length prefix
/// still unread, and a length outside the bounds ends it with the frame still
/// unread: a chunk under a digest that names no payload of this protocol, or
/// one longer than any its fork has, costs its sender's bytes and nothing here.
pub(crate) async fn read_bounded_chunked_response<T, V, B, F>(
    io: &mut T,
    protocol_label: &str,
    limits: ChunkLimits,
    bounds_for: B,
    decode: F,
) -> io::Result<ChunkedResponse<V>>
where
    T: AsyncRead + Unpin + Send,
    B: Fn(&[u8]) -> io::Result<SizeBounds>,
    F: Fn(&[u8], &[u8]) -> io::Result<V>,
{
    let ChunkLimits {
        has_context,
        max_chunks,
        max_bytes,
    } = limits;
    let mut items = Vec::new();
    // Counts every chunk, not just the ones that decoded.
    let mut chunks = 0_usize;
    // Likewise every chunk's payload, kept or not.
    let mut payload_bytes = 0_usize;

    loop {
        if chunks > 0 && max_bytes.is_some_and(|max_bytes| payload_bytes >= max_bytes) {
            debug!(
                chunks,
                payload_bytes, "Stopped reading {protocol_label} response at its byte limit"
            );
            break;
        }
        let mut result_byte = 0_u8;
        if let Err(err) = io.read_exact(std::slice::from_mut(&mut result_byte)).await {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                break;
            }
            return Err(err);
        }
        let code = ResponseCode::from(result_byte);

        chunks += 1;
        if chunks > max_chunks {
            return Err(invalid(format!(
                "{protocol_label} response exceeded {max_chunks} chunks"
            )));
        }

        if code != ResponseCode::SUCCESS {
            let error = read_error_chunk(io, protocol_label, code).await?;
            return Ok(ChunkedResponse {
                items,
                error: Some(error),
            });
        }

        // An error chunk carries its `ErrorMessage` straight after the code
        // byte, with the context field left empty, so only a success chunk
        // reaches here to read one. The buffer is on the stack and reused, so
        // a long response does not allocate once per chunk for four bytes.
        let mut context_buf = [0_u8; FORK_DIGEST_CONTEXT_LEN];
        let context: &[u8] = if has_context {
            io.read_exact(&mut context_buf).await?;
            &context_buf
        } else {
            &[]
        };

        let decoded = decode_payload_within(io, bounds_for(context)?).await?;
        let payload = decoded.uncompressed;
        payload_bytes = payload_bytes.saturating_add(payload.len());
        metrics::observe_reqresp_response_chunk_size(
            protocol_label,
            payload.len(),
            decoded.compressed_size,
        );

        items.push(decode(context, &payload)?);
    }

    Ok(ChunkedResponse { items, error: None })
}

/// Read the `ErrorMessage` of a chunk whose result `code` is not SUCCESS: the
/// [`ErrorChunk`] that ends the response.
///
/// The message is at most 256 bytes, so its length prefix is refused above
/// that before any of it is read, and a message that cannot be read is an
/// `Err`. phase0: "Clients MUST treat as valid any byte sequences", so
/// whatever bytes it holds are kept, and logged lossily as UTF-8.
///
/// The error chunk of every response, of one chunk or of many.
pub(crate) async fn read_error_chunk<T>(
    io: &mut T,
    protocol_label: &str,
    code: ResponseCode,
) -> io::Result<ErrorChunk>
where
    T: AsyncRead + Unpin + Send,
{
    let decoded = decode_payload_within(io, 0..=MAX_ERROR_MESSAGE_SIZE)
        .await
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "{protocol_label} response ended with {code:?} and an unreadable error message: {err}"
                ),
            )
        })?;
    metrics::observe_reqresp_response_chunk_size(
        protocol_label,
        decoded.uncompressed.len(),
        decoded.compressed_size,
    );
    let error_message = String::from_utf8_lossy(&decoded.uncompressed);
    debug!(?code, %error_message, "{protocol_label} response ended with a non-success code");
    let message = ErrorMessage::try_from(decoded.uncompressed).map_err(|_| {
        invalid(format!(
            "{protocol_label} error message is longer than {MAX_ERROR_MESSAGE_SIZE} bytes"
        ))
    })?;
    Ok(ErrorChunk { code, message })
}

/// Write a varint-prefixed, snappy-compressed SSZ payload. Returns the size
/// of the snappy-compressed bytes (excluding the varint length prefix).
///
/// An empty payload is still a snappy stream, which must start with its
/// stream identifier: it goes out as the length prefix `0x00` followed by
/// [`STREAM_IDENTIFIER`], eleven bytes, ten of them compressed.
pub async fn write_payload<T>(io: &mut T, encoded: &[u8]) -> io::Result<usize>
where
    T: AsyncWrite + Unpin,
{
    let uncompressed_size = encoded.len();
    // Stop ourselves from sending messages our peers won't receive.
    if !fits_one_chunk(uncompressed_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message size exceeds maximum allowed",
        ));
    }
    // The encoder writes the stream identifier with its first data chunk, so
    // it writes nothing at all for an empty input.
    let buf = if encoded.is_empty() {
        STREAM_IDENTIFIER.to_vec()
    } else {
        let mut compressor = FrameEncoder::new(encoded);
        let mut buf = Vec::new();
        io::Read::read_to_end(&mut compressor, &mut buf)?;
        buf
    };

    let mut size_buf = [0; 5];
    let varint_buf = encode_varint(uncompressed_size as u32, &mut size_buf);
    io.write_all(varint_buf).await?;
    io.write_all(&buf).await?;

    Ok(buf.len())
}

/// Encodes a u32 as a varint into the provided buffer, returning a slice of the buffer
/// containing the encoded bytes.
pub fn encode_varint(mut value: u32, dst: &mut [u8; 5]) -> &[u8] {
    for i in 0..5 {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        dst[i] = byte;
        if value == 0 {
            return &dst[..=i];
        }
    }
    &dst[..]
}

/// The longest varint a `u32` needs: five 7-bit groups.
const MAX_VARINT_LEN: usize = 5;

/// The longest varint a `u64` needs: ten 7-bit groups, the tenth holding only
/// bit 63.
const MAX_VARINT64_LEN: usize = 10;

/// Decode a varint from a byte buffer, returning the value and remaining bytes.
///
/// A varint that does not end within [`MAX_VARINT_LEN`] bytes, or whose value
/// does not fit a `u32`, is refused. Its fifth byte carries bits 28..35, and
/// keeping only the low 32 would read a length the peer never declared: `80 80
/// 80 80 10` is 2^32, which a `u32` accumulator read as 0, under every size
/// limit. So is a varint longer than its value needs (`80 00` for 0, `81 00`
/// for 1): each value has one encoding.
///
/// The inverse of [`encode_varint`]. The stream reader takes the wider `u64`
/// prefix phase0 allows instead, through [`decode_canonical_varint`].
#[allow(dead_code)] // the slice form of what `encode_varint` writes
pub fn decode_varint(buf: &[u8]) -> io::Result<(u32, &[u8])> {
    let end = buf.len().min(MAX_VARINT_LEN);
    if !buf[..end].iter().any(|byte| byte & 0x80 == 0) {
        return Err(invalid(
            "message size prefix is unterminated or longer than 5 bytes",
        ));
    }
    let (value, len) = decode_canonical_varint(&buf[..end])?;
    let value = u32::try_from(value).map_err(|_| invalid("message size does not fit 32 bits"))?;
    Ok((value, &buf[len..]))
}

/// Decode the unsigned varint at the start of `buf` as a `u64`, returning it
/// and the number of bytes it took.
///
/// Refused: a varint that does not end within `buf` or within
/// [`MAX_VARINT64_LEN`] bytes, one whose value overflows 64 bits, and one
/// longer than its value needs, which is one whose last byte is zero after
/// another (`80 00`, `81 00`).
fn decode_canonical_varint(buf: &[u8]) -> io::Result<(u64, usize)> {
    let mut value = 0_u64;

    for (i, &byte) in buf.iter().take(MAX_VARINT64_LEN).enumerate() {
        // The tenth byte holds bit 63 alone, and has to end the varint.
        if i == MAX_VARINT64_LEN - 1 && byte > 1 {
            return Err(invalid("message size prefix overflows 64 bits"));
        }
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(invalid("message size prefix is not minimally encoded"));
            }
            return Ok((value, i + 1));
        }
    }

    Err(invalid(
        "message size prefix is unterminated or longer than 10 bytes",
    ))
}

/// A stream for tests of what is refused before its payload is read.
#[cfg(test)]
pub(crate) mod test_support {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures::io::Cursor;

    use super::*;

    /// A stream that fails the test when it is read past its last byte.
    ///
    /// A stream that merely ended there would not tell a length refused from
    /// its prefix from one accepted and then missing its frame: both are
    /// errors.
    pub(crate) struct NothingMore(Cursor<Vec<u8>>);

    impl NothingMore {
        pub(crate) fn after(bytes: Vec<u8>) -> Self {
            Self(Cursor::new(bytes))
        }
    }

    impl AsyncRead for NothingMore {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            assert!(
                self.0.position() < self.0.get_ref().len() as u64,
                "read past the bytes that settle the answer"
            );
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    /// The length prefix of a payload of `size` bytes, and none of its frame.
    pub(crate) fn length_prefix(size: usize) -> Vec<u8> {
        let size = u32::try_from(size).expect("a length this node could declare");
        encode_varint(size, &mut [0; 5]).to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{NothingMore, length_prefix};
    use super::{
        CHECKSUM_LEN, CHUNK_HEADER_LEN, ChunkLimits, ChunkedResponse, DataChunkDecoder,
        DecodedPayload, ErrorChunk, MAX_CHUNK_DATA_LEN, MAX_COMPRESSED_PAYLOAD_SIZE,
        MAX_ERROR_MESSAGE_SIZE, MAX_PAYLOAD_SIZE, STREAM_IDENTIFIER, crc32c,
        decode_canonical_varint, decode_payload, decode_payload_within, decode_varint,
        encode_varint, fits_one_chunk, masked_crc32c, max_compressed_len, raw_block_len,
        read_chunked_response, write_payload,
    };
    use crate::req_resp::messages::{ErrorMessage, ResponseCode};
    use futures::{executor::block_on, io::Cursor};
    use std::io::ErrorKind;

    /// `len` bytes snappy cannot shrink (xorshift output), so their frame is
    /// the largest one a payload of that size makes: every chunk stored
    /// uncompressed, with its header and checksum.
    fn incompressible(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// The writer sends exactly what the reader accepts: a payload of
    /// `MAX_PAYLOAD_SIZE` bytes, and one of a byte less, round-trips through
    /// `write_payload` and `decode_payload` even when it does not compress,
    /// its frame within `MAX_COMPRESSED_PAYLOAD_SIZE`; one byte more is
    /// refused by the writer and, declared by a peer, by the reader. A writer
    /// cutting below the reader's bound would leave a protocol-sized block out
    /// of an answer that reads as complete.
    #[tokio::test]
    async fn the_writer_sends_exactly_the_payloads_the_reader_accepts() {
        for len in [MAX_PAYLOAD_SIZE - 1, MAX_PAYLOAD_SIZE] {
            assert!(fits_one_chunk(len), "{len} bytes fit one chunk");
            let payload = incompressible(len);
            let mut stream = Cursor::new(Vec::new());
            let compressed_size = write_payload(&mut stream, &payload)
                .await
                .unwrap_or_else(|err| panic!("{len} bytes are written: {err}"));
            assert!(compressed_size <= MAX_COMPRESSED_PAYLOAD_SIZE);
            let decoded = decode_payload(&mut Cursor::new(stream.into_inner()))
                .await
                .unwrap_or_else(|err| panic!("{len} bytes read back: {err}"));
            assert_eq!(decoded.uncompressed, payload, "{len} bytes");
        }

        let over = incompressible(MAX_PAYLOAD_SIZE + 1);
        assert!(!fits_one_chunk(over.len()));
        assert!(
            write_payload(&mut Cursor::new(Vec::new()), &over)
                .await
                .is_err()
        );
        let mut size_buf = [0; 5];
        let declared = encode_varint((MAX_PAYLOAD_SIZE + 1) as u32, &mut size_buf).to_vec();
        assert!(decode_payload(&mut Cursor::new(declared)).await.is_err());
    }

    /// A declared length outside its bounds is refused with the frame unread,
    /// and both bounds themselves are read. `MAX_PAYLOAD_SIZE` holds even where
    /// the bounds given are wider.
    #[tokio::test]
    async fn a_length_outside_its_bounds_is_refused_before_the_frame_is_read() {
        for (bounds, declared) in [
            (8..=16, 7),
            (8..=16, 17),
            (8..=16, 0),
            (0..=MAX_PAYLOAD_SIZE, MAX_PAYLOAD_SIZE + 1),
            (0..=usize::MAX, MAX_PAYLOAD_SIZE + 1),
        ] {
            let what = format!("{declared} bytes within {bounds:?}");
            let mut stream = NothingMore::after(length_prefix(declared));
            let Err(err) = decode_payload_within(&mut stream, bounds).await else {
                panic!("{what}: accepted");
            };
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{what}: {err}");
        }
        for len in [8, 16] {
            let wire = written(&vec![7; len]);
            let decoded = decode_payload_within(&mut Cursor::new(wire), 8..=16)
                .await
                .unwrap_or_else(|err| panic!("{len} bytes: {err}"));
            assert_eq!(decoded.uncompressed, vec![7; len]);
        }
    }

    #[test]
    fn test_decode_varint() {
        // Example from https://protobuf.dev/programming-guides/encoding/
        let buf = [0b10010110, 0b00000001];
        let (value, rest) = decode_varint(&buf).unwrap();
        assert_eq!(value, 150);

        let expected: &[u8] = &[];
        assert_eq!(rest, expected);
    }

    /// The fifth byte of a length prefix carries bits 28..35, and the three
    /// above bit 31 were shifted out of a `u32` accumulator. `80 80 80 80 10`
    /// declares 2^32 bytes, far over `MAX_PAYLOAD_SIZE`, and was read as a
    /// length of zero, so the size check passed and the stream was answered as
    /// an empty payload.
    #[test]
    fn a_length_prefix_wider_than_u32_is_refused() {
        let wire = [0x80, 0x80, 0x80, 0x80, 0x10];
        assert!(decode_varint(&wire).is_err());

        let decoded = block_on(decode_payload(&mut Cursor::new(wire.to_vec())));
        assert!(
            decoded.is_err(),
            "a prefix declaring 2^32 bytes was accepted as {} bytes",
            decoded.unwrap().uncompressed.len()
        );
    }

    #[test]
    fn the_widest_length_prefix_that_fits_u32_is_read() {
        let (value, rest) = decode_varint(&[0xff, 0xff, 0xff, 0xff, 0x0f, 0xaa]).unwrap();
        assert_eq!(value, u32::MAX);
        assert_eq!(rest, &[0xaa]);
    }

    #[test]
    fn a_length_prefix_longer_than_five_bytes_is_refused() {
        // Non-minimal, and its value (zero) fits, but no `u32` needs six bytes.
        assert!(decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]).is_err());
        // Unterminated.
        assert!(decode_varint(&[0x80, 0x80]).is_err());
    }

    #[tokio::test]
    async fn decode_payload_leaves_following_payload_in_stream() {
        let first = b"first payload";
        let second = b"second payload";

        let mut stream = Cursor::new(Vec::new());
        let first_compressed_size = write_payload(&mut stream, first).await.unwrap();
        let second_compressed_size = write_payload(&mut stream, second).await.unwrap();

        let mut stream = Cursor::new(stream.into_inner());

        let decoded = decode_payload(&mut stream).await.unwrap();
        assert_eq!(decoded.uncompressed, first);
        assert_eq!(
            decoded.uncompressed.capacity(),
            decoded.uncompressed.len(),
            "no slack is kept past the read"
        );
        assert_eq!(decoded.compressed_size, first_compressed_size);

        let decoded = decode_payload(&mut stream).await.unwrap();
        assert_eq!(decoded.uncompressed, second);
        assert_eq!(decoded.compressed_size, second_compressed_size);
    }

    #[tokio::test]
    async fn decode_payload_reads_all_snappy_chunks_for_one_payload() {
        let payload = vec![42; 128 * 1024];

        let mut stream = Cursor::new(Vec::new());
        let compressed_size = write_payload(&mut stream, &payload).await.unwrap();

        let mut stream = Cursor::new(stream.into_inner());
        let decoded = decode_payload(&mut stream).await.unwrap();

        assert_eq!(decoded.uncompressed, payload);
        assert_eq!(decoded.compressed_size, compressed_size);
    }

    /// Counts the bytes the current thread holds, and their peak, so a test
    /// can see what one poll allocated. Per thread, so tests running in
    /// parallel do not show up in each other's numbers.
    mod probe {
        use std::{
            alloc::{GlobalAlloc, Layout, System},
            cell::Cell,
        };

        thread_local! {
            static LIVE: Cell<usize> = const { Cell::new(0) };
            static PEAK: Cell<usize> = const { Cell::new(0) };
        }

        pub struct Probe;

        // SAFETY: every call is forwarded to `System` unchanged; the
        // bookkeeping only touches const-initialized thread-locals, which do
        // not allocate.
        unsafe impl GlobalAlloc for Probe {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let ptr = unsafe { System.alloc(layout) };
                if !ptr.is_null() {
                    let _ = LIVE.try_with(|live| {
                        live.set(live.get() + layout.size());
                        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
                    });
                }
                ptr
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                unsafe { System.dealloc(ptr, layout) };
                let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(layout.size())));
            }

            // Forwarded to the system's own `realloc`, which can grow in
            // place, rather than the trait's default alloc-copy-free: this
            // allocator serves every test in the crate's test binary.
            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                let grown = unsafe { System.realloc(ptr, layout, new_size) };
                if !grown.is_null() {
                    let _ = LIVE.try_with(|live| {
                        live.set(live.get().saturating_sub(layout.size()) + new_size);
                        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
                    });
                }
                grown
            }
        }

        /// The most this thread held at once while `f` ran, above what it
        /// held before.
        pub fn peak_during(f: impl FnOnce()) -> usize {
            let before = LIVE.with(Cell::get);
            PEAK.with(|peak| peak.set(before));
            f();
            PEAK.with(Cell::get) - before
        }
    }

    #[global_allocator]
    static ALLOCATOR: probe::Probe = probe::Probe;

    /// Serves `bytes`, then never anything else: a peer that has stopped
    /// sending but keeps the stream open.
    struct StallsAfter(Cursor<Vec<u8>>);

    impl futures::AsyncRead for StallsAfter {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let remaining = self.0.get_ref().len() as u64 - self.0.position();
            if remaining == 0 {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    /// A chunk header declaring ~12 MB, all the frame budget of the largest
    /// payload leaves it, and then silence, must not cost ~12 MB: the buffer
    /// may only grow with bytes that arrived.
    #[test]
    fn a_declared_chunk_length_is_not_allocated_before_it_arrives() {
        use futures::FutureExt as _;

        let declared =
            max_compressed_len(MAX_PAYLOAD_SIZE) - STREAM_IDENTIFIER.len() - CHUNK_HEADER_LEN;
        let mut size_buf = [0; 5];
        let mut wire = encode_varint(MAX_PAYLOAD_SIZE as u32, &mut size_buf).to_vec();
        wire.extend_from_slice(&STREAM_IDENTIFIER);
        wire.push(0x00); // a compressed-data chunk
        wire.extend_from_slice(&(declared as u32).to_le_bytes()[..3]);
        wire.extend_from_slice(&[0xaa; 16]); // a little of it, then nothing

        let mut stream = StallsAfter(Cursor::new(wire));
        let peak = probe::peak_during(|| {
            let mut decode = Box::pin(decode_payload(&mut stream));
            assert!(decode.as_mut().now_or_never().is_none(), "still waiting");
        });

        assert!(
            peak < 64 * 1024,
            "{peak} bytes held for a chunk that sent 16 of its {declared}"
        );
    }

    /// A compressed data chunk whose block claims the most a chunk may hold
    /// and carries a few bytes that decompress to nothing of the kind.
    fn forged_chunk() -> Vec<u8> {
        let mut size_buf = [0; 5];
        let mut body = vec![0; CHECKSUM_LEN];
        body.extend_from_slice(encode_varint(MAX_CHUNK_DATA_LEN as u32, &mut size_buf));
        body.extend_from_slice(&[0xaa; 8]);
        chunk(0x00, &body)
    }

    /// A length prefix declaring the largest payload, chunks that fill a
    /// megabyte of it, then one of a few bytes that claims the most a chunk
    /// may hold: the frame must fail with neither claim ever allocated for the
    /// payload. Its buffer is exactly full when the forged chunk comes, so
    /// making room for that chunk before it decompressed would double it.
    #[test]
    fn a_claimed_uncompressed_size_is_not_allocated_before_it_decompresses() {
        let filled = 1024 * 1024;
        let data = vec![0x5a; MAX_CHUNK_DATA_LEN];
        let frame = [
            STREAM_IDENTIFIER.to_vec(),
            compressed_chunk(&data).repeat(filled / MAX_CHUNK_DATA_LEN),
            forged_chunk(),
        ]
        .concat();
        let mut stream = Cursor::new(prefixed(MAX_PAYLOAD_SIZE, &frame));

        let mut decoded = None;
        let peak = probe::peak_during(|| {
            decoded = Some(block_on(decode_payload(&mut stream)));
        });

        assert!(decoded.expect("ran").is_err());
        // The payload so far, the decoder's scratch block, and the small
        // buffer the chunks' compressed bytes arrive in.
        let bound = filled + MAX_CHUNK_DATA_LEN + 16 * 1024;
        assert!(
            peak < bound,
            "{peak} bytes held for a frame that decompresses to {filled}"
        );
    }

    /// Chunk by chunk: what a chunk that fails leaves of the payload is the
    /// very buffer the chunks before it filled, not grown and not moved,
    /// whether the chunk fails to decompress or fails its checksum.
    #[test]
    fn a_forged_chunk_leaves_the_payload_buffer_as_it_was() {
        let data = vec![0x5a; MAX_CHUNK_DATA_LEN];
        let body = |chunk: Vec<u8>| chunk[CHUNK_HEADER_LEN..].to_vec();
        let with_wrong_checksum = |chunk: Vec<u8>| {
            let mut body = body(chunk);
            body[0] ^= 1;
            body
        };
        let mut decoder = DataChunkDecoder::default();
        let mut payload = Vec::new();
        let mut append = |payload: &mut Vec<u8>, chunk_type, body: &[u8]| {
            let data = decoder.decode(chunk_type, body, MAX_PAYLOAD_SIZE)?;
            payload.extend_from_slice(data);
            std::io::Result::Ok(())
        };
        append(&mut payload, 0x00, &body(compressed_chunk(&data))).expect("a valid chunk");
        payload.shrink_to_fit();
        let before = (payload.as_ptr(), payload.len(), payload.capacity());
        assert_eq!(before.1, before.2, "no room for another chunk");

        for (chunk_type, forged) in [
            (0x00, body(forged_chunk())),
            (0x00, with_wrong_checksum(compressed_chunk(&data))),
            (0x01, with_wrong_checksum(uncompressed_chunk(&data))),
        ] {
            assert!(append(&mut payload, chunk_type, &forged).is_err());
            let after = (payload.as_ptr(), payload.len(), payload.capacity());
            assert_eq!(after, before);
        }

        // The same decoder, its scratch block reused, still reads the next.
        append(&mut payload, 0x00, &body(compressed_chunk(b"next"))).expect("a valid chunk");
        assert_eq!(payload[data.len()..], *b"next");
    }

    /// The scratch block holds one chunk's most and never more, whatever order
    /// the chunks' sizes come in, and nothing at all until a compressed chunk
    /// needs it.
    #[test]
    fn the_scratch_block_never_outgrows_one_chunk() {
        let mut decoder = DataChunkDecoder::default();
        let mut decode = |chunk: Vec<u8>| {
            let body = &chunk[CHUNK_HEADER_LEN..];
            let len = decoder
                .decode(chunk[0], body, MAX_PAYLOAD_SIZE)
                .expect("a valid chunk")
                .len();
            (len, decoder.block.capacity())
        };
        assert_eq!(decode(uncompressed_chunk(&[0x5a; 3])), (3, 0));
        for len in [1, 40_000, 50_000, 65_535, MAX_CHUNK_DATA_LEN, 7] {
            let (decoded, capacity) = decode(compressed_chunk(&incompressible(len)));
            assert_eq!(decoded, len);
            assert!(
                capacity <= MAX_CHUNK_DATA_LEN,
                "{capacity} bytes kept after a chunk of {len}"
            );
        }
    }

    /// A compressed data chunk holding the one byte `0x5a`, its block's
    /// length of 1 spelled as `preamble`.
    fn one_byte_chunk(preamble: &[u8]) -> Vec<u8> {
        let mut body = masked_crc32c(&[0x5a]).to_le_bytes().to_vec();
        body.extend_from_slice(preamble);
        // A one-byte literal: tag `(1 - 1) << 2 | 0b00`, then the byte.
        body.extend_from_slice(&[0x00, 0x5a]);
        chunk(0x00, &body)
    }

    /// The length inside a compressed chunk is snappy's, not the wire's: it
    /// may be spelled longer than it needs, up to five bytes. The same `81 00`
    /// in front of the frame is refused.
    #[test]
    fn a_block_length_may_be_longer_than_its_value_needs_within_five_bytes() {
        for preamble in [&[0x01][..], &[0x81, 0x00], &[0x81, 0x80, 0x80, 0x80, 0x00]] {
            let frame = [STREAM_IDENTIFIER.to_vec(), one_byte_chunk(preamble)].concat();
            let decoded = decode(&prefixed(1, &frame)).expect("a valid block");
            assert_eq!(decoded.uncompressed, [0x5a], "{preamble:02x?}");

            let outer = [&[0x81, 0x00][..], &frame].concat();
            assert!(decode(&outer).is_err(), "{preamble:02x?}");
        }
    }

    /// A block length that runs past five bytes is refused, though its value
    /// is small and everything after it, checksum included, is right; `snap`
    /// alone would decompress it. So is one of five bytes that does not fit 32
    /// bits, and one that never ends.
    #[test]
    fn a_block_length_longer_than_five_bytes_or_32_bits_is_refused() {
        let six_bytes = [0x81, 0x80, 0x80, 0x80, 0x80, 0x00];
        let chunk = one_byte_chunk(&six_bytes);
        let block = &chunk[CHUNK_HEADER_LEN + CHECKSUM_LEN..];
        assert_eq!(
            snap::raw::Decoder::new().decompress_vec(block).ok(),
            Some(vec![0x5a])
        );
        let frame = [STREAM_IDENTIFIER.to_vec(), chunk].concat();
        assert!(decode(&prefixed(1, &frame)).is_err());

        assert_eq!(
            raw_block_len(&[0xff, 0xff, 0xff, 0xff, 0x0f]).expect("32 bits"),
            u32::MAX as usize
        );
        assert!(raw_block_len(&[0x80, 0x80, 0x80, 0x80, 0x10]).is_err());
        assert!(raw_block_len(&[0x80, 0x80]).is_err());
        assert!(raw_block_len(&[]).is_err());
    }

    /// An empty payload is still a snappy stream, so it goes out as its
    /// length prefix and the stream identifier, eleven bytes with ten of them
    /// compressed, and is read back to exactly that, leaving the payloads
    /// after it on the stream.
    #[tokio::test]
    async fn decode_payload_handles_empty_payload_before_following_payload() {
        let second = b"after empty";

        let mut stream = Cursor::new(Vec::new());
        for _ in 0..3 {
            let empty_compressed_size = write_payload(&mut stream, &[]).await.unwrap();
            assert_eq!(empty_compressed_size, 10);
        }
        write_payload(&mut stream, second).await.unwrap();
        let wire = stream.into_inner();
        let empty = [
            0x00, 0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y',
        ];
        assert_eq!(wire[..33], empty.repeat(3));

        let mut stream = Cursor::new(wire);
        for _ in 0..3 {
            let decoded = decode_payload(&mut stream).await.unwrap();
            assert!(decoded.uncompressed.is_empty());
            assert_eq!(decoded.compressed_size, 10);
        }
        assert_eq!(
            stream.position(),
            33,
            "no byte past each identifier is read"
        );

        let decoded = decode_payload(&mut stream).await.unwrap();
        assert_eq!(decoded.uncompressed, second);
    }

    /// `payload` as `write_payload` puts it on the wire.
    fn written(payload: &[u8]) -> Vec<u8> {
        let mut stream = Cursor::new(Vec::new());
        block_on(write_payload(&mut stream, payload)).expect("writes");
        stream.into_inner()
    }

    /// The snappy frames `write_payload` writes for `payload`, without the
    /// length prefix.
    fn frames(payload: &[u8]) -> Vec<u8> {
        let wire = written(payload);
        let (_, frames) = decode_varint(&wire).expect("a length prefix");
        frames.to_vec()
    }

    /// `frames` behind a length prefix declaring `size` bytes.
    fn prefixed(size: usize, frames: &[u8]) -> Vec<u8> {
        let mut size_buf = [0; 5];
        let mut wire = encode_varint(size as u32, &mut size_buf).to_vec();
        wire.extend_from_slice(frames);
        wire
    }

    /// One chunk: its type, its 3-byte little-endian length, then `body`.
    fn chunk(chunk_type: u8, body: &[u8]) -> Vec<u8> {
        let mut chunk = vec![chunk_type];
        chunk.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
        chunk.extend_from_slice(body);
        chunk
    }

    /// An uncompressed data chunk holding `data`, behind its checksum.
    fn uncompressed_chunk(data: &[u8]) -> Vec<u8> {
        let mut body = masked_crc32c(data).to_le_bytes().to_vec();
        body.extend_from_slice(data);
        chunk(0x01, &body)
    }

    /// A compressed data chunk holding `data`, behind its checksum.
    fn compressed_chunk(data: &[u8]) -> Vec<u8> {
        let mut body = masked_crc32c(data).to_le_bytes().to_vec();
        body.extend(
            snap::raw::Encoder::new()
                .compress_vec(data)
                .expect("compresses"),
        );
        chunk(0x00, &body)
    }

    fn decode(wire: &[u8]) -> std::io::Result<DecodedPayload> {
        block_on(decode_payload(&mut Cursor::new(wire.to_vec())))
    }

    /// The stream identifier is mandatory before an empty payload's nothing
    /// as before anything else: missing, cut short, malformed, or behind
    /// another chunk, it is refused.
    #[test]
    fn an_empty_payload_needs_its_stream_identifier() {
        assert_eq!(
            decode(&prefixed(0, &STREAM_IDENTIFIER))
                .expect("read")
                .compressed_size,
            10
        );

        assert!(decode(&[0x00]).is_err(), "missing");
        assert!(
            decode(&prefixed(0, &STREAM_IDENTIFIER[..7])).is_err(),
            "cut short"
        );
        let mut malformed = STREAM_IDENTIFIER;
        malformed[9] = b'X';
        assert!(decode(&prefixed(0, &malformed)).is_err(), "malformed");
        assert!(
            decode(&prefixed(0, &chunk(0xff, b"sNaPpYY"))).is_err(),
            "wrong length"
        );
        for first in [chunk(0x80, b"x"), chunk(0xfe, &[]), uncompressed_chunk(&[])] {
            let wire = prefixed(0, &[first, STREAM_IDENTIFIER.to_vec()].concat());
            assert!(decode(&wire).is_err(), "behind {:#04x}", wire[1]);
        }
    }

    /// A non-empty payload's frame must open with the stream identifier too.
    #[test]
    fn a_payload_needs_its_stream_identifier_first() {
        let payload = b"a payload behind its stream identifier";
        let frames = frames(payload);
        assert_eq!(frames[..10], STREAM_IDENTIFIER);
        assert_eq!(
            decode(&prefixed(payload.len(), &frames))
                .expect("read")
                .uncompressed,
            payload
        );

        let missing = &frames[STREAM_IDENTIFIER.len()..];
        assert!(
            decode(&prefixed(payload.len(), missing)).is_err(),
            "missing"
        );
        let mut malformed = frames.clone();
        malformed[4] = b'S';
        assert!(
            decode(&prefixed(payload.len(), &malformed)).is_err(),
            "malformed"
        );
        let behind_skippable = [chunk(0xfe, &[0; 3]), frames.clone()].concat();
        assert!(
            decode(&prefixed(payload.len(), &behind_skippable)).is_err(),
            "behind a skippable chunk"
        );
    }

    /// After the first, further stream identifiers and skippable chunks may
    /// appear anywhere, between data chunks included; they are read past,
    /// whatever their length, and count against `max_compressed_len` of the
    /// declared size like every other frame byte.
    #[test]
    fn identifiers_and_skippable_chunks_after_the_first_are_read_within_the_budget() {
        // Two data chunks' worth, and compressible, so the budget leaves room.
        let payload: Vec<u8> = (0..100_000_u32).map(|i| (i % 251) as u8).collect();
        let budget = max_compressed_len(payload.len());
        let frames = frames(&payload);
        let data = &frames[STREAM_IDENTIFIER.len()..];
        let first_len =
            CHUNK_HEADER_LEN + u32::from_le_bytes([data[1], data[2], data[3], 0]) as usize;
        let (first, second) = data.split_at(first_len);
        assert!(!second.is_empty(), "a second data chunk follows the first");

        let interleaved = |padding: usize| {
            [
                STREAM_IDENTIFIER.to_vec(),
                chunk(0xfe, &[0; 5]),
                STREAM_IDENTIFIER.to_vec(),
                first.to_vec(),
                chunk(0x80, &vec![0xaa; padding]),
                STREAM_IDENTIFIER.to_vec(),
                second.to_vec(),
            ]
            .concat()
        };
        let fill = budget - interleaved(0).len();
        // Past what snappy's own frame reader takes a skippable chunk to be
        // (its largest compressed block), which this reader must not inherit.
        assert!(fill > 76_490);

        let at_budget = interleaved(fill);
        assert_eq!(at_budget.len(), budget);
        let decoded = decode(&prefixed(payload.len(), &at_budget)).expect("within the budget");
        assert_eq!(decoded.uncompressed, payload);
        assert_eq!(decoded.compressed_size, budget);

        assert!(decode(&prefixed(payload.len(), &interleaved(fill + 1))).is_err());
    }

    /// Chunk types `0x02..=0x7f` are reserved and unskippable; `0x80..=0xfe`
    /// are skipped.
    #[test]
    fn a_reserved_unskippable_chunk_is_refused() {
        let payload = b"payload";
        let frames = frames(payload);
        let with = |chunk_type: u8| {
            let wire = [
                STREAM_IDENTIFIER.to_vec(),
                chunk(chunk_type, b"abc"),
                frames[STREAM_IDENTIFIER.len()..].to_vec(),
            ]
            .concat();
            decode(&prefixed(payload.len(), &wire))
        };
        for chunk_type in [0x02, 0x40, 0x7f] {
            assert!(with(chunk_type).is_err(), "{chunk_type:#04x}");
        }
        for chunk_type in [0x80, 0xc0, 0xfd, 0xfe] {
            assert_eq!(
                with(chunk_type).expect("skipped").uncompressed,
                payload,
                "{chunk_type:#04x}"
            );
        }
    }

    /// A data chunk, compressed or not, holds at most 65536 bytes.
    #[test]
    fn a_data_chunk_holds_at_most_65536_bytes() {
        for (len, accepted) in [(65_536, true), (65_537, false)] {
            let data = incompressible(len);
            for data_chunk in [uncompressed_chunk(&data), compressed_chunk(&data)] {
                let chunk_type = data_chunk[0];
                let frame = [STREAM_IDENTIFIER.to_vec(), data_chunk].concat();
                assert!(frame.len() <= max_compressed_len(len), "within the budget");
                let decoded = decode(&prefixed(len, &frame));
                assert_eq!(
                    decoded.is_ok(),
                    accepted,
                    "{len} bytes in {chunk_type:#04x}"
                );
            }
        }
    }

    #[test]
    fn a_data_chunk_with_a_wrong_checksum_is_refused() {
        let payload = b"a checked payload";
        let mut frames = frames(payload);
        // A one-chunk payload's checksum follows its chunk's header.
        let checksum_at = STREAM_IDENTIFIER.len() + CHUNK_HEADER_LEN;
        frames[checksum_at] ^= 1;
        assert!(decode(&prefixed(payload.len(), &frames)).is_err());

        for mut data_chunk in [uncompressed_chunk(payload), compressed_chunk(payload)] {
            let frame = [STREAM_IDENTIFIER.to_vec(), data_chunk.clone()].concat();
            assert!(decode(&prefixed(payload.len(), &frame)).is_ok());
            data_chunk[CHUNK_HEADER_LEN + 3] ^= 0x80;
            let frame = [STREAM_IDENTIFIER.to_vec(), data_chunk].concat();
            assert!(decode(&prefixed(payload.len(), &frame)).is_err());
        }
    }

    /// The checksum is the framing format's masked CRC-32C: the standard
    /// check value pins the CRC itself, and snappy's own encoder, which
    /// checksums with an implementation of its own, is read back at every
    /// length around the eight-byte stride and across chunk boundaries.
    #[test]
    fn the_checksum_is_snappys_masked_crc32c() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);

        let payload = b"a one-chunk payload";
        let frames = frames(payload);
        let checksum_at = STREAM_IDENTIFIER.len() + CHUNK_HEADER_LEN;
        let stored: [u8; 4] = frames[checksum_at..checksum_at + 4]
            .try_into()
            .expect("four bytes");
        assert_eq!(u32::from_le_bytes(stored), masked_crc32c(payload));

        for len in (1..=40).chain([65_535, 65_536, 65_537, 200_003]) {
            for payload in [incompressible(len), vec![0x5a; len]] {
                let decoded = decode(&written(&payload)).expect("reads");
                assert_eq!(decoded.uncompressed, payload, "{len} bytes");
            }
        }
    }

    #[test]
    fn a_frame_that_decompresses_past_its_declared_size_is_refused() {
        let payload = incompressible(100);
        let frames = frames(&payload);
        assert!(decode(&prefixed(100, &frames)).is_ok());
        assert!(decode(&prefixed(50, &frames)).is_err());
        assert!(decode(&prefixed(99, &frames)).is_err());
    }

    #[test]
    fn a_frame_cut_short_is_refused() {
        let payload = incompressible(300);
        let wire = written(&payload);
        // Inside the length prefix, the stream identifier, the data chunk's
        // header, its checksum and its data.
        for len in [1, 5, 13, 17, 25, wire.len() - 1] {
            assert!(decode(&wire[..len]).is_err(), "cut at {len}");
        }
        // A frame that ends before the declared size is reached.
        assert!(decode(&prefixed(301, &frames(&payload))).is_err());
    }

    /// A varint longer than its value needs is refused: each length has one
    /// encoding.
    #[test]
    fn a_length_prefix_longer_than_its_value_needs_is_refused() {
        for prefix in [&[0x80, 0x00][..], &[0x81, 0x00], &[0xff, 0x80, 0x00]] {
            assert!(decode_varint(prefix).is_err(), "{prefix:02x?}");
            assert!(decode_canonical_varint(prefix).is_err(), "{prefix:02x?}");
            let wire = [prefix, &STREAM_IDENTIFIER[..]].concat();
            assert!(decode(&wire).is_err(), "{prefix:02x?}");
        }
    }

    #[test]
    fn minimal_length_prefixes_at_group_boundaries_are_read() {
        for (prefix, value) in [
            (&[0x00][..], 0_u32),
            (&[0x7f][..], 127),
            (&[0x80, 0x01][..], 128),
            (&[0xff, 0x7f][..], 16_383),
            (&[0x80, 0x80, 0x01][..], 16_384),
        ] {
            let (read, rest) = decode_varint(prefix).expect("minimal");
            assert_eq!((read, rest.len()), (value, 0), "{prefix:02x?}");
            assert_eq!(
                decode_canonical_varint(prefix).expect("minimal"),
                (u64::from(value), prefix.len())
            );
        }
        let empty = decode(&[&[0x00][..], &STREAM_IDENTIFIER].concat()).expect("read");
        assert!(empty.uncompressed.is_empty());
    }

    /// The length prefix may run to ten bytes, the width of a `u64`, and is
    /// held to the payload bound on all 64 bits before it is narrowed.
    #[test]
    fn a_length_prefix_is_read_as_a_u64_and_bounded_before_narrowing() {
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(
            decode_canonical_varint(&max).expect("u64::MAX"),
            (u64::MAX, 10)
        );
        assert!(decode(&[&max[..], &STREAM_IDENTIFIER].concat()).is_err());

        let mut overflow = max;
        overflow[9] = 0x02;
        assert!(
            decode_canonical_varint(&overflow).is_err(),
            "overflows 64 bits"
        );
        let eleven = [&[0x80; 10][..], &[0x01]].concat();
        assert!(decode_canonical_varint(&eleven).is_err(), "eleven bytes");
        assert!(decode(&eleven).is_err());
        assert!(decode_canonical_varint(&[0x80]).is_err(), "unterminated");
        assert!(decode(&[0x80]).is_err(), "cut short");

        let mut size_buf = [0; 5];
        let one_over = encode_varint(MAX_PAYLOAD_SIZE as u32 + 1, &mut size_buf);
        assert!(decode(&[one_over, &STREAM_IDENTIFIER].concat()).is_err());
    }

    #[test]
    fn the_transmit_ceiling_covers_the_largest_payloads_frames() {
        assert_eq!(
            MAX_COMPRESSED_PAYLOAD_SIZE,
            max_compressed_len(MAX_PAYLOAD_SIZE) + 1024
        );
    }

    #[test]
    fn the_error_message_bound_is_the_error_message_types() {
        assert!(ErrorMessage::try_from(vec![0; MAX_ERROR_MESSAGE_SIZE]).is_ok());
        assert!(ErrorMessage::try_from(vec![0; MAX_ERROR_MESSAGE_SIZE + 1]).is_err());
    }

    /// A success chunk: the result code, `context` when the protocol has one,
    /// then the payload.
    fn success_chunk(payload: &[u8], context: Option<[u8; 4]>) -> Vec<u8> {
        let mut wire = vec![0];
        wire.extend(context.into_iter().flatten());
        wire.extend(written(payload));
        wire
    }

    /// An error chunk: the result code, then the `ErrorMessage`, with no
    /// context bytes.
    fn error_chunk(code: ResponseCode, message: &[u8]) -> Vec<u8> {
        [vec![u8::from(code)], written(message)].concat()
    }

    /// Read `wire` as a chunked response under `limits`, returning the result
    /// and how many bytes of the stream were read.
    fn read_with(
        wire: &[u8],
        limits: ChunkLimits,
    ) -> (std::io::Result<ChunkedResponse<Vec<u8>>>, usize) {
        let expected_context = if limits.has_context { 4 } else { 0 };
        let mut stream = Cursor::new(wire.to_vec());
        let result = block_on(read_chunked_response(
            &mut stream,
            "test",
            limits,
            |context, payload| {
                assert_eq!(context.len(), expected_context);
                Ok(payload.to_vec())
            },
        ));
        (result, stream.position() as usize)
    }

    fn read_response(
        wire: &[u8],
        has_context: bool,
    ) -> (std::io::Result<ChunkedResponse<Vec<u8>>>, usize) {
        let limits = ChunkLimits {
            has_context,
            max_chunks: 16,
            max_bytes: None,
        };
        read_with(wire, limits)
    }

    /// The `ErrorChunk` an error chunk carrying `message` under `code` reads as.
    fn error_read_as(code: ResponseCode, message: &[u8]) -> Option<ErrorChunk> {
        let message = ErrorMessage::try_from(message.to_vec()).expect("within 256 bytes");
        Some(ErrorChunk { code, message })
    }

    /// Every non-success code ends the response with that code and the
    /// peer's message, and the stream is not read past it.
    #[test]
    fn an_error_chunk_ends_the_response() {
        let trailing = success_chunk(b"never read", None);
        for code in [
            ResponseCode::INVALID_REQUEST,
            ResponseCode::SERVER_ERROR,
            ResponseCode::RESOURCE_UNAVAILABLE,
            ResponseCode(4),
            ResponseCode(200),
        ] {
            let error = error_chunk(code, b"nothing to serve");
            let (result, read) = read_response(&[error.clone(), trailing.clone()].concat(), false);
            let answer = result.expect("an error chunk is an answer");
            assert!(answer.items.is_empty(), "{code:?}");
            assert_eq!(
                answer.error,
                error_read_as(code, b"nothing to serve"),
                "{code:?}"
            );
            assert_eq!(read, error.len(), "{code:?}: nothing after it is read");
        }
    }

    /// Success chunks before an error chunk do not make the response a
    /// success: it still ends with the error, and the context bytes, which an
    /// error chunk leaves out, are not looked for in it.
    #[test]
    fn an_error_chunk_after_success_chunks_still_ends_the_response() {
        let context = Some([0x0a, 0x0b, 0x0c, 0x0d]);
        let before = [
            success_chunk(b"first", context),
            success_chunk(b"", context),
        ]
        .concat();
        let error = error_chunk(ResponseCode::SERVER_ERROR, b"failed to read");
        let wire = [
            before.clone(),
            error.clone(),
            success_chunk(b"third", context),
        ]
        .concat();

        let (result, read) = read_response(&wire, true);
        let answer = result.expect("an error chunk is an answer");
        assert_eq!(answer.items, [b"first".to_vec(), Vec::new()]);
        assert_eq!(
            answer.error,
            error_read_as(ResponseCode::SERVER_ERROR, b"failed to read")
        );
        assert_eq!(read, before.len() + error.len());
    }

    /// An `ErrorMessage` is up to 256 bytes of anything, UTF-8 or not; one
    /// byte more is refused from its length prefix, before any of it is read.
    #[test]
    fn an_error_message_is_up_to_256_bytes_of_anything() {
        let message = [0xff_u8, 0xfe, 0x80, 0x00].repeat(64);
        assert_eq!(message.len(), MAX_ERROR_MESSAGE_SIZE);
        let error = error_chunk(ResponseCode::SERVER_ERROR, &message);
        let (result, read) = read_response(&[error.clone(), vec![0xaa; 3]].concat(), false);
        let answer = result.expect("an error chunk is an answer");
        assert_eq!(
            answer.error,
            error_read_as(ResponseCode::SERVER_ERROR, &message)
        );
        assert_eq!(read, error.len());

        let over = error_chunk(
            ResponseCode::SERVER_ERROR,
            &vec![b'x'; MAX_ERROR_MESSAGE_SIZE + 1],
        );
        let (result, read) = read_response(&over, false);
        assert_eq!(result.expect_err("refused").kind(), ErrorKind::InvalidData);
        assert_eq!(read, 3, "the code byte and the two-byte length prefix");
    }

    /// Success chunks alone are read to EOF, empty payloads among them, and
    /// the chunk and byte limits still apply.
    #[test]
    fn success_chunks_are_read_to_eof_within_the_limits() {
        let wire = [
            success_chunk(b"a", None),
            success_chunk(b"", None),
            success_chunk(b"bb", None),
        ]
        .concat();
        let (result, read) = read_response(&wire, false);
        let answer = result.expect("read to EOF");
        assert_eq!(answer.items, [b"a".to_vec(), Vec::new(), b"bb".to_vec()]);
        assert_eq!(answer.error, None);
        assert_eq!(read, wire.len());

        let (result, _) = read_with(
            &wire,
            ChunkLimits {
                has_context: false,
                max_chunks: 2,
                max_bytes: None,
            },
        );
        assert!(result.is_err(), "a third chunk is over max_chunks");

        let (result, read) = read_with(
            &wire,
            ChunkLimits {
                has_context: false,
                max_chunks: 16,
                max_bytes: Some(1),
            },
        );
        let answer = result.expect("stopped");
        assert_eq!(answer.items, [b"a".to_vec()]);
        assert_eq!(answer.error, None);
        assert_eq!(read, success_chunk(b"a", None).len());
    }
}
