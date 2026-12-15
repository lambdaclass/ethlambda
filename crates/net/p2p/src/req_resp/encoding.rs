use std::io;

use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use snap::read::FrameEncoder;
use tracing::debug;

use super::messages::{ErrorMessage, ResponseCode};
use crate::metrics;
use libssz::SszDecode as _;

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

/// Whether an SSZ payload of `size` bytes is one this node sends as a
/// response chunk: at most `MAX_PAYLOAD_SIZE`, exactly what
/// [`decode_payload`] accepts.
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

/// Decode a varint-prefixed, snappy-compressed SSZ payload from an async reader.
pub async fn decode_payload<T>(io: &mut T) -> io::Result<DecodedPayload>
where
    T: AsyncRead + Unpin + Send,
{
    let size = read_varint(io).await?;

    if size as usize > MAX_PAYLOAD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message size exceeds maximum allowed",
        ));
    }

    if size == 0 {
        return Ok(DecodedPayload {
            uncompressed: Vec::new(),
            compressed_size: 0,
        });
    }

    let (uncompressed, compressed_size) = read_snappy_frame(io, size as usize).await?;

    Ok(DecodedPayload {
        uncompressed,
        compressed_size,
    })
}

async fn read_varint<T>(io: &mut T) -> io::Result<u32>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = [0_u8; MAX_VARINT_LEN];

    for i in 0..MAX_VARINT_LEN {
        io.read_exact(&mut buf[i..=i]).await?;

        if buf[i] & 0x80 == 0 {
            return decode_varint(&buf[..=i]).map(|(size, _)| size);
        }
    }

    Err(invalid("message size prefix is longer than 5 bytes"))
}

async fn read_snappy_frame<T>(
    io: &mut T,
    expected_uncompressed_size: usize,
) -> io::Result<(Vec<u8>, usize)>
where
    T: AsyncRead + Unpin + Send,
{
    let mut frame = Vec::new();
    let mut uncompressed_len = 0_usize;

    while uncompressed_len < expected_uncompressed_size {
        let mut header = [0_u8; 4];
        io.read_exact(&mut header).await?;
        let chunk_type = header[0];
        let chunk_len = u32::from_le_bytes([header[1], header[2], header[3], 0]) as usize;

        if frame.len() + header.len() + chunk_len > MAX_COMPRESSED_PAYLOAD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "compressed message size exceeds maximum allowed",
            ));
        }

        frame.extend_from_slice(&header);

        // Grow with the bytes that arrive, not with the length the header
        // declares: sizing the buffer up front would commit up to
        // MAX_COMPRESSED_PAYLOAD_SIZE per stream on the peer's word alone,
        // before it has sent any of it.
        let data_start = frame.len();
        let received = (&mut *io)
            .take(chunk_len as u64)
            .read_to_end(&mut frame)
            .await?;
        if received < chunk_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snappy chunk ended before its declared length",
            ));
        }
        let data = &frame[data_start..];

        let chunk_uncompressed_len = match chunk_type {
            0x00 => {
                let block = data.get(4..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "compressed chunk too short")
                })?;
                snap::raw::decompress_len(block)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
            }
            0x01 => chunk_len.checked_sub(4).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "uncompressed chunk too short")
            })?,
            0x80..=0xff => 0,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported snappy chunk type",
                ));
            }
        };

        uncompressed_len = uncompressed_len
            .checked_add(chunk_uncompressed_len)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "uncompressed size overflow")
            })?;

        if uncompressed_len > expected_uncompressed_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uncompressed size does not match received size",
            ));
        }
    }

    // Grown with what the decoder produces, as the compressed frame is with
    // what arrives: the lengths above are the peer's claims (the size prefix,
    // each block's own header), and a buffer sized on them would be committed
    // before a byte of it is shown to decompress. It starts at twice the
    // compressed bytes actually received, a size the peer paid for in
    // bandwidth and about what SSZ payloads decompress to, so a typical
    // payload is not grown by doubling from empty.
    let decoder = snap::read::FrameDecoder::new(frame.as_slice());
    let initial_capacity = expected_uncompressed_size.min(frame.len().saturating_mul(2));
    let mut uncompressed = Vec::with_capacity(initial_capacity);
    io::Read::read_to_end(
        &mut io::Read::take(decoder, expected_uncompressed_size as u64),
        &mut uncompressed,
    )?;
    if uncompressed.len() < expected_uncompressed_size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snappy frame decompressed to less than its declared size",
        ));
    }
    // Growing by doubling, or a starting size above what the frame decoded
    // to, can leave up to twice the payload's size reserved, and the payload
    // is held well past this function (a range answer keeps
    // every chunk until it is handed over): give the slack back.
    uncompressed.shrink_to_fit();

    Ok((uncompressed, frame.len()))
}

/// The width of a `<context-bytes>` field.
///
/// One value rather than a per-protocol number, because `ForkDigest`-context is
/// the only context shape either chain uses: "A fixed-width 4 byte
/// `<context-bytes>`, set to the `ForkDigest` matching the chunk". The spec does
/// leave the field "defined per req-resp method", so a method that ever defines
/// a different one would need more than [`ChunkLimits::has_context`] can say.
pub const FORK_DIGEST_CONTEXT_LEN: usize = 4;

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
    /// memory. Set to the widest answer the protocol can legitimately produce,
    /// which is the request ceiling: a peer sending more than was ever askable
    /// for is not answering a request.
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
/// A chunk with a non-success code is logged and skipped rather than ending the
/// read, and the first one is returned beside the items
/// ([`ChunkedResponse::error`]): the caller decides what an answer that stopped
/// on an error means. A block answer becomes an error response whatever came
/// before the error, since a range answer that ends in `SERVER_ERROR` did not
/// serve its tail and must not read as a range whose last slots were empty;
/// column and envelope answers keep the items they read. The stream ends at
/// EOF, or once `max_bytes` of payload have been read,
/// which leaves the rest of the peer's answer unread. `Err` only on an I/O error other than
/// `UnexpectedEof`, on more than `max_chunks` chunks, or when `decode` refuses
/// one, in which case nothing read so far is returned: a peer that mis-encodes
/// one chunk has not shown itself trustworthy about the others.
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
    let ChunkLimits {
        has_context,
        max_chunks,
        max_bytes,
    } = limits;
    let mut items = Vec::new();
    let mut error = None;
    // Counts every chunk, not just the ones that decoded: a stream of error
    // chunks costs the same to read as a stream of blocks.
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

        // Only on the success path: an error chunk carries an `ErrorMessage`
        // straight after the code byte, with the context field left empty. The
        // buffer is on the stack and reused, so a long response does not
        // allocate once per chunk for four bytes.
        let mut context_buf = [0_u8; FORK_DIGEST_CONTEXT_LEN];
        let context: &[u8] = if has_context && code == ResponseCode::SUCCESS {
            io.read_exact(&mut context_buf).await?;
            &context_buf
        } else {
            &[]
        };

        let decoded = decode_payload(io).await?;
        let payload = decoded.uncompressed;
        payload_bytes = payload_bytes.saturating_add(payload.len());
        metrics::observe_reqresp_response_chunk_size(
            protocol_label,
            payload.len(),
            decoded.compressed_size,
        );

        if code != ResponseCode::SUCCESS {
            let message = ErrorMessage::from_ssz_bytes(&payload).ok();
            let error_message = message
                .as_ref()
                .map(|msg| String::from_utf8_lossy(msg).into_owned())
                .unwrap_or_else(|| "<invalid error message>".to_string());
            debug!(?code, %error_message, "Skipping response chunk with non-success code");
            error.get_or_insert(ErrorChunk {
                code,
                message: message.unwrap_or_default(),
            });
            continue;
        }

        items.push(decode(context, &payload)?);
    }

    Ok(ChunkedResponse { items, error })
}

/// Write a varint-prefixed, snappy-compressed SSZ payload. Returns the size
/// of the snappy-compressed bytes (excluding the varint length prefix).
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
    let mut compressor = FrameEncoder::new(encoded);

    let mut buf = Vec::new();
    io::Read::read_to_end(&mut compressor, &mut buf)?;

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

/// Decode a varint from a byte buffer, returning the value and remaining bytes.
///
/// A varint that does not end within [`MAX_VARINT_LEN`] bytes, or whose value
/// does not fit a `u32`, is refused. Its fifth byte carries bits 28..35, and
/// keeping only the low 32 would read a length the peer never declared: `80 80
/// 80 80 10` is 2^32, which a `u32` accumulator read as 0, under every size
/// limit.
pub fn decode_varint(buf: &[u8]) -> io::Result<(u32, &[u8])> {
    let mut result = 0_u64;

    for (i, byte) in buf.iter().take(MAX_VARINT_LEN).enumerate() {
        result |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            let value =
                u32::try_from(result).map_err(|_| invalid("message size does not fit 32 bits"))?;
            return Ok((value, &buf[i + 1..]));
        }
    }

    Err(invalid(
        "message size prefix is unterminated or longer than 5 bytes",
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_COMPRESSED_PAYLOAD_SIZE, MAX_PAYLOAD_SIZE, decode_payload, decode_varint,
        encode_varint, fits_one_chunk, write_payload,
    };
    use futures::{executor::block_on, io::Cursor};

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

    /// A chunk header declaring ~12 MB, and then silence, must not cost
    /// ~12 MB: the buffer may only grow with bytes that arrived.
    #[test]
    fn a_declared_chunk_length_is_not_allocated_before_it_arrives() {
        use futures::FutureExt as _;

        let declared = MAX_COMPRESSED_PAYLOAD_SIZE - 64;
        let mut size_buf = [0; 5];
        let mut wire = encode_varint(MAX_PAYLOAD_SIZE as u32, &mut size_buf).to_vec();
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

    /// A size prefix declaring the largest payload, then one chunk of a few
    /// bytes whose block header claims all of it, must fail without the
    /// declared size ever being allocated: the uncompressed buffer grows with
    /// what the frame decompresses to, not with what it says it will.
    #[test]
    fn a_claimed_uncompressed_size_is_not_allocated_before_it_decompresses() {
        let mut size_buf = [0; 5];
        let mut wire = encode_varint(MAX_PAYLOAD_SIZE as u32, &mut size_buf).to_vec();
        // A compressed-data chunk: a 4-byte checksum, then a raw snappy block
        // whose length header claims MAX_PAYLOAD_SIZE, and a few bytes of it.
        let mut block = vec![0; 4];
        block.extend_from_slice(encode_varint(MAX_PAYLOAD_SIZE as u32, &mut size_buf));
        block.extend_from_slice(&[0xaa; 8]);
        wire.push(0x00);
        wire.extend_from_slice(&(block.len() as u32).to_le_bytes()[..3]);
        wire.extend_from_slice(&block);

        let mut decoded = None;
        let peak = probe::peak_during(|| {
            decoded = Some(block_on(decode_payload(&mut Cursor::new(wire.clone()))));
        });

        assert!(decoded.expect("ran").is_err());
        assert!(
            peak < 1024 * 1024,
            "{peak} bytes held for a frame that decompresses to nothing"
        );
    }

    #[tokio::test]
    async fn decode_payload_handles_empty_payload_before_following_payload() {
        let second = b"after empty";

        let mut stream = Cursor::new(Vec::new());
        let empty_compressed_size = write_payload(&mut stream, &[]).await.unwrap();
        write_payload(&mut stream, second).await.unwrap();

        let mut stream = Cursor::new(stream.into_inner());

        let decoded = decode_payload(&mut stream).await.unwrap();
        assert!(decoded.uncompressed.is_empty());
        assert_eq!(decoded.compressed_size, empty_compressed_size);

        let decoded = decode_payload(&mut stream).await.unwrap();
        assert_eq!(decoded.uncompressed, second);
    }
}
