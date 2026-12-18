//! A protobuf message framed by its unsigned-varint length, as
//! `prost-codec` (and rust-libp2p's other protobuf protocols) frame them.

use std::marker::PhantomData;

use asynchronous_codec::{Decoder, Encoder};
use bytes::{Buf, BufMut, BytesMut};

/// The longest unsigned varint a `u64` length takes.
const MAX_VARINT_LEN: usize = 10;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// `len` is the message's, without its length prefix, which `max` counts
    /// too.
    #[error("message of {len} bytes exceeds the limit of {max}, length prefix included")]
    TooLarge { len: usize, max: usize },
    #[error("malformed length prefix")]
    BadLength,
    #[error("protobuf decode: {0}")]
    Decode(#[from] prost::DecodeError),
}

/// Frames messages of type `M`, refusing any whose frame, its length prefix
/// and the message, is longer than `max_len` bytes: EIP-8529 limits the
/// encoded message including its framing.
#[derive(Debug)]
pub struct Codec<M> {
    max_len: usize,
    message: PhantomData<M>,
}

impl<M> Codec<M> {
    pub fn new(max_len: usize) -> Self {
        Self {
            max_len,
            message: PhantomData,
        }
    }

    /// Refuses a message of `len` bytes behind a length prefix of
    /// `prefix_len` if its frame is over the limit.
    fn check_frame(&self, prefix_len: usize, len: usize) -> Result<(), Error> {
        // A peer chooses `len`, up to the largest `usize`.
        if prefix_len
            .checked_add(len)
            .is_none_or(|frame| frame > self.max_len)
        {
            return Err(Error::TooLarge {
                len,
                max: self.max_len,
            });
        }
        Ok(())
    }
}

impl<M: prost::Message> Encoder for Codec<M> {
    type Item<'a> = M;
    type Error = Error;

    fn encode(&mut self, item: M, dst: &mut BytesMut) -> Result<(), Error> {
        let len = item.encoded_len();
        let mut prefix = unsigned_varint::encode::usize_buffer();
        let prefix = unsigned_varint::encode::usize(len, &mut prefix);
        self.check_frame(prefix.len(), len)?;
        dst.reserve(prefix.len() + len);
        dst.put_slice(prefix);
        item.encode(dst)
            .expect("the buffer was reserved for the whole message");
        Ok(())
    }
}

impl<M: prost::Message + Default> Decoder for Codec<M> {
    type Item = M;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<M>, Error> {
        let (len, rest) = match unsigned_varint::decode::usize(src) {
            Ok(decoded) => decoded,
            Err(unsigned_varint::decode::Error::Insufficient) if src.len() < MAX_VARINT_LEN => {
                return Ok(None);
            }
            Err(_) => return Err(Error::BadLength),
        };
        let prefix_len = src.len() - rest.len();
        // Only the prefix `len` is written as stands for it. The decoder
        // shifts the last group in without checking that its bits fit, so ten
        // bytes can also wrap around to a length within the limit.
        let mut canonical = unsigned_varint::encode::usize_buffer();
        if src[..prefix_len] != *unsigned_varint::encode::usize(len, &mut canonical) {
            return Err(Error::BadLength);
        }
        self.check_frame(prefix_len, len)?;
        if rest.len() < len {
            src.reserve(prefix_len + len - src.len());
            return Ok(None);
        }
        src.advance(prefix_len);
        let message = src.split_to(len).freeze();
        Ok(Some(M::decode(message)?))
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;
    use crate::waggle::protocol::proto::{ObjectPieces, TopicSubscription};

    #[test]
    fn a_message_round_trips_split_at_every_byte() {
        let message = ObjectPieces {
            object_id: vec![7; 48].into(),
            pieces_metadata: Some(vec![1; 16].into()),
            pieces: Some(vec![9; 300].into()),
        };
        let mut encoded = BytesMut::new();
        Codec::<ObjectPieces>::new(1024)
            .encode(message.clone(), &mut encoded)
            .unwrap();

        // Fed byte by byte, nothing decodes until the last one arrives.
        let mut codec = Codec::<ObjectPieces>::new(1024);
        let mut src = BytesMut::new();
        for (i, byte) in encoded.iter().enumerate() {
            src.put_u8(*byte);
            let decoded = codec.decode(&mut src).unwrap();
            assert_eq!(decoded.is_some(), i == encoded.len() - 1);
            if let Some(decoded) = decoded {
                assert_eq!(decoded, message);
                assert!(src.is_empty());
            }
        }
    }

    #[test]
    fn a_message_over_the_limit_is_refused_both_ways() {
        let message = TopicSubscription {
            topic_id: vec![1; 100],
        };
        let mut encoded = BytesMut::new();
        assert!(matches!(
            Codec::<TopicSubscription>::new(50).encode(message.clone(), &mut encoded),
            Err(Error::TooLarge { .. })
        ));

        Codec::<TopicSubscription>::new(1024)
            .encode(message, &mut encoded)
            .unwrap();
        assert!(matches!(
            Codec::<TopicSubscription>::new(50).decode(&mut encoded),
            Err(Error::TooLarge { .. })
        ));
    }

    /// The longest message the aggregate topic takes, framing included
    /// (EIP-8529): what the beacon wire sets the transport's limit to, under
    /// the preset this build runs.
    fn topic_limit() -> usize {
        crate::beacon::waggle::transport_config(None).max_protobuf_size()
    }

    /// The length of `message` once framed: its length prefix, then itself.
    fn framed_len(message: &TopicSubscription) -> usize {
        let len = message.encoded_len();
        unsigned_varint::encode::usize(len, &mut unsigned_varint::encode::usize_buffer()).len()
            + len
    }

    /// A subscription whose frame, length prefix included, is `frame` bytes.
    fn framed_to(frame: usize) -> TopicSubscription {
        (0..frame)
            .rev()
            .map(|len| TopicSubscription {
                topic_id: vec![7; len],
            })
            .find(|message| framed_len(message) == frame)
            .expect("a subscription frames to every length near the limit")
    }

    /// The limit is the largest piece compressed at worst, and room for the
    /// rest of the message: 28,048 bytes under the mainnet preset, less
    /// under the minimal one, whose headers are smaller.
    #[test]
    fn the_topic_limit_follows_the_preset() {
        use ethlambda_types::beacon::containers::proof_chunks::AggregatePiece;
        use ethlambda_types::beacon::preset::Preset;

        let max_piece = snap::raw::max_compress_len(AggregatePiece::max_ssz_len());
        assert_eq!(topic_limit(), max_piece + 1024);
        match Preset::active() {
            Preset::Mainnet => assert_eq!(topic_limit(), 28_048),
            Preset::Minimal => assert!(topic_limit() < 28_048),
        }
    }

    /// EIP-8529 bounds the encoded message including its framing: a frame of
    /// exactly the topic's limit, length prefix and all, is written, and one
    /// a byte longer is refused.
    #[test]
    fn the_topic_limit_counts_the_length_prefix_written() {
        let max = topic_limit();

        let mut encoded = BytesMut::new();
        Codec::<TopicSubscription>::new(max)
            .encode(framed_to(max), &mut encoded)
            .expect("a frame of the limit is written");
        assert_eq!(encoded.len(), max);

        let over = framed_to(max + 1);
        assert!(over.encoded_len() < max, "only the prefix takes it over");
        let mut encoded = BytesMut::new();
        assert!(matches!(
            Codec::<TopicSubscription>::new(max).encode(over, &mut encoded),
            Err(Error::TooLarge { .. })
        ));
        assert!(encoded.is_empty(), "nothing of it is written");
    }

    /// The same for a frame a peer sends: one of exactly the limit is read,
    /// and one a byte longer is refused on its length prefix, before the
    /// rest of it arrives.
    #[test]
    fn the_topic_limit_counts_the_length_prefix_read() {
        let max = topic_limit();
        let framed = |message: &TopicSubscription| {
            let mut frame = BytesMut::new();
            frame.put_slice(unsigned_varint::encode::usize(
                message.encoded_len(),
                &mut unsigned_varint::encode::usize_buffer(),
            ));
            frame.put_slice(&message.encode_to_vec());
            frame
        };

        let fits = framed_to(max);
        let mut frame = framed(&fits);
        assert_eq!(frame.len(), max);
        assert_eq!(
            Codec::<TopicSubscription>::new(max)
                .decode(&mut frame)
                .expect("a frame of the limit is read"),
            Some(fits)
        );

        let over = framed_to(max + 1);
        assert!(over.encoded_len() < max, "only the prefix takes it over");
        let frame = framed(&over);
        assert_eq!(frame.len(), max + 1);
        let prefix_len = frame.len() - over.encoded_len();
        for arrived in [prefix_len, frame.len()] {
            assert!(
                matches!(
                    Codec::<TopicSubscription>::new(max)
                        .decode(&mut BytesMut::from(&frame[..arrived])),
                    Err(Error::TooLarge { .. })
                ),
                "{arrived} bytes arrived"
            );
        }
    }

    /// A length prefix of the largest value a varint holds is refused, not
    /// added to the prefix's own length and wrapped under the limit.
    #[test]
    fn the_largest_length_prefix_is_refused() {
        let mut prefix = BytesMut::new();
        prefix.put_slice(unsigned_varint::encode::usize(
            usize::MAX,
            &mut unsigned_varint::encode::usize_buffer(),
        ));
        assert!(matches!(
            Codec::<TopicSubscription>::new(topic_limit()).decode(&mut prefix),
            Err(Error::TooLarge { .. })
        ));
    }

    /// A length prefix whose tenth byte holds more than the one bit a `u64`
    /// has left wraps around when decoded: nine bytes of `0x80` and a `0x02`
    /// read as zero. It is malformed, whatever it wraps to, and no message is
    /// read off it. The same prefix ending in `0x01` is the 2^63 it says, and
    /// too large.
    #[test]
    fn a_length_prefix_that_overflows_is_malformed() {
        let decode = |prefix: &[u8], message: &[u8]| {
            let mut src = BytesMut::from(prefix);
            src.put_slice(message);
            Codec::<TopicSubscription>::new(topic_limit()).decode(&mut src)
        };
        let message = TopicSubscription {
            topic_id: b"ab".to_vec(),
        }
        .encode_to_vec();
        for last in 2..=0x7f {
            let mut prefix = [0x80; MAX_VARINT_LEN];
            prefix[MAX_VARINT_LEN - 1] = last;
            assert!(
                matches!(decode(&prefix, &[]), Err(Error::BadLength)),
                "wraps to zero with {last:#04x} last"
            );
            // Wraps to the length of the message that follows.
            prefix[0] |= message.len() as u8;
            assert!(
                matches!(decode(&prefix, &message), Err(Error::BadLength)),
                "wraps to {} with {last:#04x} last",
                message.len()
            );
        }
        let mut largest_bit = [0x80; MAX_VARINT_LEN];
        largest_bit[MAX_VARINT_LEN - 1] = 1;
        assert!(matches!(
            decode(&largest_bit, &[]),
            Err(Error::TooLarge { len, .. }) if len == 1 << 63
        ));
        // Longer than any length takes, and not ended yet.
        assert!(matches!(
            decode(&[0x80; MAX_VARINT_LEN], &[]),
            Err(Error::BadLength)
        ));
        assert!(matches!(decode(&[0x80; MAX_VARINT_LEN - 1], &[]), Ok(None)));
    }

    /// A length has one encoding, the shortest: one padded with empty groups
    /// is malformed, and the shortest one is read, at each length that takes
    /// another byte.
    #[test]
    fn an_overlong_length_prefix_is_malformed() {
        let max = topic_limit();
        for len in [0usize, 1, 4, 127, 128, 16_383, 16_384, max - 3] {
            let mut buffer = unsigned_varint::encode::usize_buffer();
            let shortest = unsigned_varint::encode::usize(len, &mut buffer);
            // Read, and waiting for the message behind it.
            let mut src = BytesMut::from(shortest);
            let decoded = Codec::<TopicSubscription>::new(max).decode(&mut src);
            assert_eq!(decoded.expect("the shortest is read").is_some(), len == 0);

            for padding in 1..=MAX_VARINT_LEN - shortest.len() {
                let mut prefix = shortest.to_vec();
                *prefix.last_mut().unwrap() |= 0x80;
                prefix.resize(shortest.len() + padding - 1, 0x80);
                prefix.push(0);
                let mut src = BytesMut::from(&prefix[..]);
                src.resize(prefix.len() + len, 0);
                assert!(
                    matches!(
                        Codec::<TopicSubscription>::new(max).decode(&mut src),
                        Err(Error::BadLength)
                    ),
                    "{len} in {} bytes",
                    prefix.len()
                );
            }
        }
    }

    /// Lighthouse's crate writes a required field even when empty; the wire
    /// bytes of a subscription are therefore fixed by the protobuf schema.
    #[test]
    fn a_subscription_encodes_as_the_schema_says() {
        let mut encoded = BytesMut::new();
        Codec::<TopicSubscription>::new(1024)
            .encode(
                TopicSubscription {
                    topic_id: b"ab".to_vec(),
                },
                &mut encoded,
            )
            .unwrap();
        // Length 4; field 1, wire type 2 (bytes); length 2; "ab".
        assert_eq!(&encoded[..], &[4, 0x0a, 2, b'a', b'b']);
    }
}
