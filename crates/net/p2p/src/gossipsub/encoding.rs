use crate::req_resp::MAX_PAYLOAD_SIZE;

/// `max_compressed_len(n)` from `phase0/p2p-interface.md`, `32 + n + n / 6`:
/// the most bytes snappy's compressor writes for `n` bytes of input.
const fn max_compressed_len(n: usize) -> usize {
    32 + n + n / 6
}

/// The most bytes a gossip message's data may hold: the compressed size of
/// the largest payload, `max_compressed_len(MAX_PAYLOAD_SIZE)`. One ceiling
/// for every topic, since a topic's own bound caps the bytes the payload
/// decompresses to, never the compressed ones.
const MAX_COMPRESSED_GOSSIP_SIZE: usize = max_compressed_len(MAX_PAYLOAD_SIZE);

#[derive(Debug)]
pub enum DecompressError {
    Snap(snap::Error),
    TooLarge {
        size: usize,
        max: usize,
    },
    /// The compressed bytes alone are more than any payload's compression can
    /// take: `size` against `max_compressed_len(MAX_PAYLOAD_SIZE)`.
    CompressedTooLarge {
        size: usize,
        max: usize,
    },
    /// The preamble declares `size` bytes, which no raw snappy block of
    /// `compressed` bytes can hold.
    ImpossibleLength {
        size: usize,
        compressed: usize,
    },
}

impl std::fmt::Display for DecompressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Snap(e) => write!(f, "{e}"),
            Self::TooLarge { size, max } => {
                write!(f, "uncompressed size {size} exceeds maximum {max}")
            }
            Self::CompressedTooLarge { size, max } => {
                write!(f, "compressed size {size} exceeds maximum {max}")
            }
            Self::ImpossibleLength { size, compressed } => {
                write!(
                    f,
                    "{compressed} compressed bytes cannot hold the {size} declared"
                )
            }
        }
    }
}

impl From<snap::Error> for DecompressError {
    fn from(e: snap::Error) -> Self {
        Self::Snap(e)
    }
}

/// Decompress data using raw snappy format (for gossipsub messages).
/// Rejects payloads whose claimed uncompressed size exceeds MAX_PAYLOAD_SIZE
/// to prevent decompression bomb attacks.
///
/// What the message id reads: a message's id is taken over its decompressed
/// data whenever snappy decompresses it within `MAX_PAYLOAD_SIZE`, so this
/// applies no ceiling to the compressed bytes and takes every preamble `snap`
/// does, unlike [`decompress_message_within`], which the gossip handler runs.
/// The one length it refuses unread is one `snap` could not decompress `data`
/// to either ([`max_decompressed_len`]), so no id changes for it.
pub fn decompress_message(data: &[u8]) -> Result<Vec<u8>, DecompressError> {
    decompress_declared_within(data, MAX_PAYLOAD_SIZE)
}

/// The gossip handler's decompression: `data` no longer than
/// `max_compressed_len(MAX_PAYLOAD_SIZE)`, its length preamble one the snappy
/// format allows, then a payload no larger than `max` or `MAX_PAYLOAD_SIZE`,
/// whichever is lower. All three are checked before anything is allocated: the
/// first against `data`'s own length, the last against the length the preamble
/// declares.
pub fn decompress_message_within(data: &[u8], max: usize) -> Result<Vec<u8>, DecompressError> {
    if data.len() > MAX_COMPRESSED_GOSSIP_SIZE {
        return Err(DecompressError::CompressedTooLarge {
            size: data.len(),
            max: MAX_COMPRESSED_GOSSIP_SIZE,
        });
    }
    check_length_preamble(data)?;
    decompress_declared_within(data, max)
}

/// The most bytes snappy's length preamble takes: enough for the 32 bits of
/// the longest length the format can declare, at seven a byte.
const MAX_LENGTH_PREAMBLE_LEN: usize = 5;

/// Check the preamble of a raw snappy block: the uncompressed length as a
/// little-endian varint, "a maximum of 2^32 - 1" by the format's section 1. One
/// that has not ended within five bytes, or whose value does not fit 32 bits,
/// is not a preamble the format has. `snap` reads up to ten bytes, so it would
/// take a small length spelled in six; the format does not ask for the
/// shortest spelling, so one longer than it needs passes within the five.
fn check_length_preamble(data: &[u8]) -> Result<(), DecompressError> {
    let mut len = 0_u64;
    for (i, &byte) in data.iter().take(MAX_LENGTH_PREAMBLE_LEN).enumerate() {
        len |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return match u32::try_from(len) {
                Ok(_) => Ok(()),
                Err(_) => Err(snap::Error::Header.into()),
            };
        }
    }
    Err(snap::Error::Header.into())
}

/// No raw snappy block of `compressed` bytes decompresses to more than this.
///
/// The densest element of the format is a copy with a two-byte offset: three
/// bytes for at most 64 of output, so 64/3 bytes a byte. (A copy with a
/// one-byte offset gives 11 for two, one with a four-byte offset 64 for five,
/// and a literal less than it takes.) 22 is that ratio rounded up, so no valid
/// block is over this bound, whichever encoder wrote it.
const fn max_decompressed_len(compressed: usize) -> usize {
    compressed.saturating_mul(22).saturating_add(64)
}

/// Decompress `data` if the length snappy declares is at most `max` or
/// `MAX_PAYLOAD_SIZE`, whichever is lower, and one `data` is long enough to
/// hold.
///
/// Both are checked before the output is allocated. The declared length is the
/// sender's claim, and the message id is computed on the swarm task for every
/// message of an RPC, so without the second check a few bytes each would have
/// `MAX_PAYLOAD_SIZE` allocated and zeroed for them.
fn decompress_declared_within(data: &[u8], max: usize) -> Result<Vec<u8>, DecompressError> {
    let max = max.min(MAX_PAYLOAD_SIZE);
    let uncompressed_size = snap::raw::decompress_len(data)?;
    if uncompressed_size > max {
        return Err(DecompressError::TooLarge {
            size: uncompressed_size,
            max,
        });
    }
    if uncompressed_size > max_decompressed_len(data.len()) {
        return Err(DecompressError::ImpossibleLength {
            size: uncompressed_size,
            compressed: data.len(),
        });
    }
    let mut uncompressed_data = vec![0u8; uncompressed_size];
    snap::raw::Decoder::new().decompress(data, &mut uncompressed_data)?;
    Ok(uncompressed_data)
}

/// Compress data using raw snappy format (for gossipsub messages).
pub fn compress_message(data: &[u8]) -> Vec<u8> {
    let max_compressed_len = snap::raw::max_compress_len(data.len());
    let mut compressed = vec![0u8; max_compressed_len];
    let compressed_len = snap::raw::Encoder::new()
        .compress(data, &mut compressed)
        .expect("snappy compression should not fail");
    compressed.truncate(compressed_len);
    compressed
}

#[cfg(test)]
mod tests {
    use ethlambda_types::block::SignedBlock;
    use libssz::SszDecode;

    use super::MAX_PAYLOAD_SIZE;

    #[test]
    #[ignore = "devnet3 SSZ fixture — needs devnet4 block (SignedBlock without BlockWithAttestation wrapper)"]
    fn test_decode_block() {
        let block_bytes = include_bytes!("../../test_data/signed_block.ssz");
        let _block = SignedBlock::from_ssz_bytes(block_bytes).unwrap();
    }

    #[test]
    fn a_tighter_bound_refuses_what_the_payload_ceiling_allows() {
        let bound = 1_000;
        let at_bound = super::compress_message(&vec![7u8; bound]);
        assert_eq!(
            super::decompress_message_within(&at_bound, bound).unwrap(),
            vec![7u8; bound]
        );
        let over = super::compress_message(&vec![7u8; bound + 1]);
        assert!(super::decompress_message(&over).is_ok());
        assert!(matches!(
            super::decompress_message_within(&over, bound),
            Err(super::DecompressError::TooLarge { size, max }) if size == bound + 1 && max == bound
        ));
    }

    /// Snappy's length preamble: `n` as an unsigned LEB128 varint.
    fn preamble(mut n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    /// The ceiling on the compressed bytes is read off their own length,
    /// before and apart from the declared one: data exactly at the ceiling
    /// goes on to the declared length (here over `MAX_PAYLOAD_SIZE`, so
    /// refused there), and one byte more is refused for its length alone.
    #[test]
    fn the_compressed_ceiling_is_checked_before_the_declared_length() {
        let ceiling = super::MAX_COMPRESSED_GOSSIP_SIZE;
        assert_eq!(ceiling, 32 + MAX_PAYLOAD_SIZE + MAX_PAYLOAD_SIZE / 6);
        assert_eq!(ceiling, 12_233_418);
        let mut data = preamble(MAX_PAYLOAD_SIZE + 1);
        data.resize(ceiling, 0);
        assert!(matches!(
            super::decompress_message_within(&data, MAX_PAYLOAD_SIZE),
            Err(super::DecompressError::TooLarge { size, .. }) if size == MAX_PAYLOAD_SIZE + 1
        ));
        data.push(0);
        assert!(matches!(
            super::decompress_message_within(&data, MAX_PAYLOAD_SIZE),
            Err(super::DecompressError::CompressedTooLarge { size, max })
                if size == ceiling + 1 && max == ceiling
        ));
        // A topic's tighter bound changes nothing about the ceiling.
        assert!(matches!(
            super::decompress_message_within(&data, 1_000),
            Err(super::DecompressError::CompressedTooLarge { .. })
        ));
    }

    /// A payload spelled out one literal byte at a time compresses to twice
    /// its size: valid snappy whose data is past the ceiling though its payload
    /// is well inside `MAX_PAYLOAD_SIZE`. The gossip handler's decompression
    /// refuses it; the message id's still reads it, so the id stays the one
    /// taken over the decompressed payload.
    #[test]
    fn the_message_id_decompression_applies_no_compressed_ceiling() {
        let payload_len = super::MAX_COMPRESSED_GOSSIP_SIZE / 2 + 1;
        let mut data = preamble(payload_len);
        for _ in 0..payload_len {
            // A one-byte literal: tag `(1 - 1) << 2 | 0b00`, then the byte.
            data.extend_from_slice(&[0x00, 0xab]);
        }
        assert!(data.len() > super::MAX_COMPRESSED_GOSSIP_SIZE);
        assert!(payload_len < MAX_PAYLOAD_SIZE);
        assert_eq!(
            super::decompress_message(&data).expect("valid snappy within the payload ceiling"),
            vec![0xab; payload_len]
        );
        assert!(matches!(
            super::decompress_message_within(&data, MAX_PAYLOAD_SIZE),
            Err(super::DecompressError::CompressedTooLarge { .. })
        ));
    }

    /// A block of the one byte `0x5a`, its length of 1 spelled as `preamble`.
    fn one_byte_block(preamble: &[u8]) -> Vec<u8> {
        [preamble, &[0x00, 0x5a]].concat()
    }

    /// A preamble may be longer than its length needs, up to five bytes. One
    /// of six is refused though `snap` reads it, and its message id is still
    /// taken over the payload `snap` gives.
    #[test]
    fn a_length_preamble_takes_at_most_five_bytes() {
        for preamble in [&[0x01][..], &[0x81, 0x00], &[0x81, 0x80, 0x80, 0x80, 0x00]] {
            let payload = super::decompress_message_within(&one_byte_block(preamble), 1);
            assert_eq!(payload.expect("a valid block"), [0x5a], "{preamble:02x?}");
        }
        let six_bytes = one_byte_block(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x00]);
        assert!(is_bad_preamble(&six_bytes));
        assert_eq!(
            super::decompress_message(&six_bytes).expect("snap reads it"),
            [0x5a]
        );
    }

    /// A preamble that fits five bytes and not 32 bits, one that never ends,
    /// and none at all.
    #[test]
    fn a_length_preamble_holds_a_whole_32_bit_length() {
        assert!(is_bad_preamble(&[0x80, 0x80, 0x80, 0x80, 0x10]));
        assert!(is_bad_preamble(&[0x80, 0x80]));
        assert!(is_bad_preamble(&[]));
        assert!(matches!(
            super::decompress_message_within(&[0xff, 0xff, 0xff, 0xff, 0x0f], 1),
            Err(super::DecompressError::TooLarge { size, .. }) if size == u32::MAX as usize
        ));
    }

    /// A few bytes that declare `MAX_PAYLOAD_SIZE` are refused by their own
    /// length, on the message id's path and the handler's, before the output
    /// is allocated: `ImpossibleLength` is returned ahead of the allocation,
    /// where `snap` would only fail after it.
    #[test]
    fn a_length_the_data_cannot_hold_is_refused_before_allocating() {
        let mut data = preamble(MAX_PAYLOAD_SIZE);
        data.resize(6, 0);
        for refused in [
            super::decompress_message(&data),
            super::decompress_message_within(&data, MAX_PAYLOAD_SIZE),
        ] {
            assert!(matches!(
                refused,
                Err(super::DecompressError::ImpossibleLength { size, compressed: 6 })
                    if size == MAX_PAYLOAD_SIZE
            ));
        }
    }

    /// The densest block the format has: one literal byte, then nothing but
    /// 64-byte copies of it at three bytes each. It decompresses at every
    /// size, so the bound refuses no valid block.
    #[test]
    fn the_densest_snappy_block_is_within_the_bound() {
        for copies in [1, 2, 100, (MAX_PAYLOAD_SIZE - 1) / 64] {
            let len = 1 + 64 * copies;
            let mut data = preamble(len);
            data.extend_from_slice(&[0x00, 0x5a]);
            for _ in 0..copies {
                // Copy with a two-byte offset: tag `(64 - 1) << 2 | 0b10`, then
                // the offset, one byte back.
                data.extend_from_slice(&[0xfe, 0x01, 0x00]);
            }
            let payload = super::decompress_message(&data).expect("a valid block");
            assert_eq!(payload.len(), len);
            assert!(payload.iter().all(|&byte| byte == 0x5a));
        }
        let zeros = vec![0u8; 1024 * 1024];
        let compressed = super::compress_message(&zeros);
        assert_eq!(super::decompress_message(&compressed).unwrap(), zeros);
    }

    fn is_bad_preamble(data: &[u8]) -> bool {
        matches!(
            super::decompress_message_within(data, MAX_PAYLOAD_SIZE),
            Err(super::DecompressError::Snap(snap::Error::Header))
        )
    }
}
