//! The beacon req/resp decoders on hostile streams.
//!
//! The first byte picks what the rest is:
//!
//! - A request or single-chunk body (`Status` v1/v2, `MetaData` v1/v2/v3,
//!   `Ping`, `Goodbye`, the by-range and by-root request bodies), after the
//!   framing is stripped: decoded the way the codec decodes it, and on success
//!   re-encoded to the same bytes.
//! - A whole response stream for blocks, data column sidecars or execution
//!   payload envelopes, through the node's own chunk reader
//!   (`ethlambda_p2p::beacon::encoding::decode_*_response`): result byte,
//!   fork-digest context, unsigned-varint length, snappy frames, all bounded by
//!   the node's limits. What it accepts is written back with the node's own
//!   response writer and read again, which must give the same items, less any
//!   the writer skips: it sends nothing over [`WRITER_PAYLOAD_CEILING`], the
//!   reader's own `MAX_PAYLOAD_SIZE`, so it skips nothing the reader accepted.

use std::fmt::Debug;

use ethlambda_p2p::MAX_PAYLOAD_SIZE;
use ethlambda_p2p::beacon::encoding;
use ethlambda_p2p::beacon::messages::{
    BeaconBlocksByRangeRequest, BeaconMetaData, BeaconStatus, DataColumnsByRangeRequest,
    DataColumnsByRootIdentifiers, ExecutionPayloadEnvelopeRoots,
    ExecutionPayloadEnvelopesByRangeRequest, Goodbye, Ping,
};
use ethlambda_p2p::beacon::protocols;
use ethlambda_p2p::lean::messages::RequestedBlockRoots;
use ethlambda_types::beacon::primitives::Root;
use futures::executor::block_on;
use futures::io::Cursor;
use libssz::{SszDecode, SszEncode};

use crate::ssz_roundtrip::decode_canonical;
use crate::{Outcome, every_fork_config};

/// The `genesis_validators_root` every response's fork digests are computed
/// against. The seeds are built with the same one.
pub const GENESIS_VALIDATORS_ROOT: Root = Root::ZERO;

/// The largest SSZ payload the node's response writers send in one chunk
/// (`fits_one_chunk` in `ethlambda_p2p`'s req/resp encoding, private). They
/// skip a bigger item, and the readers accept anything up to the same
/// `MAX_PAYLOAD_SIZE`, so every item a stream read from a peer holds is one
/// the writer sends back.
const WRITER_PAYLOAD_CEILING: usize = MAX_PAYLOAD_SIZE;

/// The items a response writer sends out of `items`, in order: those whose SSZ
/// encoding, `ssz_len` bytes long, fits [`WRITER_PAYLOAD_CEILING`].
fn written_by_writer<T: Clone>(items: &[T], ssz_len: impl Fn(&T) -> usize) -> Vec<T> {
    items
        .iter()
        .filter(|item| ssz_len(item) <= WRITER_PAYLOAD_CEILING)
        .cloned()
        .collect()
}

const STATUS_PROTOCOLS: [&str; 2] = [protocols::STATUS_V1, protocols::STATUS_V2];
const METADATA_PROTOCOLS: [&str; 3] = [
    protocols::METADATA_V1,
    protocols::METADATA_V2,
    protocols::METADATA_V3,
];

pub fn fuzz_p2p_reqresp_decode(data: &[u8]) -> Outcome {
    crate::select_preset();
    let Some((&selector, body)) = data.split_first() else {
        return Outcome::Shallow;
    };
    let deep = match selector % 16 {
        selector @ 0..=1 => status(STATUS_PROTOCOLS[usize::from(selector)], body),
        selector @ 2..=4 => metadata(METADATA_PROTOCOLS[usize::from(selector - 2)], body),
        5 => canonical::<BeaconBlocksByRangeRequest>(body),
        6 => canonical::<DataColumnsByRangeRequest>(body),
        7 => canonical::<DataColumnsByRootIdentifiers>(body),
        8 => canonical::<ExecutionPayloadEnvelopesByRangeRequest>(body),
        9 => canonical::<ExecutionPayloadEnvelopeRoots>(body),
        10 => canonical::<Ping>(body),
        11 => canonical::<Goodbye>(body),
        12 => canonical::<RequestedBlockRoots>(body),
        13 => blocks_response(body),
        14 => data_column_sidecars_response(body),
        _ => envelopes_response(body),
    };
    Outcome::from_deep(deep)
}

fn canonical<T>(bytes: &[u8]) -> bool
where
    T: SszDecode + SszEncode + PartialEq + Debug,
{
    decode_canonical::<T>(bytes).is_some()
}

fn status(protocol: &str, body: &[u8]) -> bool {
    let Ok(status) = encoding::decode_status(protocol, body) else {
        return false;
    };
    let encoded = encoding::encode_status(protocol, &status).expect("decoded for this protocol");
    assert_eq!(encoded, body, "{protocol}: not the canonical encoding");
    // The other version's decoder never takes this one's bytes: they differ
    // by a trailing field, so one of the two lengths is always wrong.
    let other = STATUS_PROTOCOLS
        .into_iter()
        .find(|&candidate| candidate != protocol)
        .expect("two versions");
    assert!(
        encoding::decode_status(other, body).is_err(),
        "{protocol} bytes decoded as {other}"
    );
    matches!(
        (protocol, &status),
        (protocols::STATUS_V1, BeaconStatus::V1(_)) | (protocols::STATUS_V2, BeaconStatus::V2(_))
    )
}

fn metadata(protocol: &str, body: &[u8]) -> bool {
    let Ok(metadata) = encoding::decode_metadata(protocol, body) else {
        return false;
    };
    let encoded =
        encoding::encode_metadata(protocol, &metadata).expect("decoded for this protocol");
    assert_eq!(encoded, body, "{protocol}: not the canonical encoding");
    matches!(
        (protocol, &metadata),
        (protocols::METADATA_V1, BeaconMetaData::V1(_))
            | (protocols::METADATA_V2, BeaconMetaData::V2(_))
            | (protocols::METADATA_V3, BeaconMetaData::V3(_))
    )
}

fn blocks_response(stream: &[u8]) -> bool {
    let config = every_fork_config();
    let label = protocols::BLOCKS_BY_RANGE_V2;
    let read = |bytes: &[u8]| {
        block_on(encoding::decode_blocks_response(
            &mut Cursor::new(bytes),
            label,
            &config,
            GENESIS_VALIDATORS_ROOT,
            usize::MAX,
        ))
    };
    // An answer that ends on an error chunk is an error response to the
    // node; what it carried before is still what the writer must reproduce.
    let Ok(blocks) = read(stream).map(|answer| answer.items) else {
        return false;
    };
    let mut written = Cursor::new(Vec::new());
    block_on(encoding::write_blocks_response(
        &mut written,
        label,
        &config,
        GENESIS_VALIDATORS_ROOT,
        &blocks,
    ))
    .expect("blocks the reader accepted are writable");
    let again = read(written.get_ref())
        .expect("the writer's own stream reads back")
        .items;
    let kept = written_by_writer(&blocks, |block| block.to_ssz().len());
    assert_eq!(again, kept, "blocks response: write then read");
    !blocks.is_empty()
}

fn data_column_sidecars_response(stream: &[u8]) -> bool {
    let config = every_fork_config();
    let label = protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1;
    let read = |bytes: &[u8]| {
        block_on(encoding::decode_data_column_sidecars_response(
            &mut Cursor::new(bytes),
            label,
            &config,
            GENESIS_VALIDATORS_ROOT,
            usize::MAX,
        ))
    };
    let Ok(answer) = read(stream) else {
        return false;
    };
    let sidecars = answer.items;
    let mut written = Cursor::new(Vec::new());
    block_on(encoding::write_data_column_sidecars_response(
        &mut written,
        label,
        &config,
        GENESIS_VALIDATORS_ROOT,
        &sidecars,
    ))
    .expect("sidecars the reader accepted are writable");
    let again = read(written.get_ref())
        .expect("the writer's own stream reads back")
        .items;
    let kept = written_by_writer(&sidecars, |sidecar| sidecar.to_ssz().len());
    assert_eq!(again, kept, "sidecars response: write then read");
    !sidecars.is_empty()
}

fn envelopes_response(stream: &[u8]) -> bool {
    let config = every_fork_config();
    let label = protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1;
    let read = |bytes: &[u8]| {
        block_on(encoding::decode_execution_payload_envelopes_response(
            &mut Cursor::new(bytes),
            label,
            &config,
            GENESIS_VALIDATORS_ROOT,
            usize::MAX,
        ))
    };
    let Ok(answer) = read(stream) else {
        return false;
    };
    let envelopes = answer.items;
    let mut written = Cursor::new(Vec::new());
    block_on(encoding::write_execution_payload_envelopes_response(
        &mut written,
        label,
        &config,
        GENESIS_VALIDATORS_ROOT,
        &envelopes,
    ))
    .expect("envelopes the reader accepted are writable");
    let again = read(written.get_ref())
        .expect("the writer's own stream reads back")
        .items;
    let kept = written_by_writer(&envelopes, |envelope| envelope.to_ssz().len());
    assert_eq!(again, kept, "envelopes response: write then read");
    !envelopes.is_empty()
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, electra};
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::BlsSignature;

    use super::*;

    /// An electra block, inside `every_fork_config`'s electra epoch, whose SSZ
    /// is exactly `size` bytes: its one transaction takes up the difference.
    fn block_of_size(size: usize) -> SignedBeaconBlock {
        let mut block = electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: 5 * preset::slots_per_epoch() + 2,
                proposer_index: 5,
                parent_root: Root::repeat_byte(3),
                state_root: Root::repeat_byte(4),
                body: electra::BeaconBlockBody::empty(),
            },
            signature: BlsSignature::default(),
        };
        // One transaction adds its 4-byte offset and its bytes.
        let base = SignedBeaconBlock::Electra(block.clone()).to_ssz().len() + 4;
        let transaction = vec![0x5a; size - base]
            .try_into()
            .expect("under MAX_BYTES_PER_TRANSACTION");
        block
            .message
            .body
            .execution_payload
            .transactions
            .push(transaction)
            .expect("under MAX_TRANSACTIONS_PER_PAYLOAD");
        let block = SignedBeaconBlock::Electra(block);
        assert_eq!(block.to_ssz().len(), size);
        block
    }

    #[test]
    fn the_writer_keeps_exactly_what_written_by_writer_keeps() {
        crate::select_preset();
        let config = every_fork_config();
        let label = protocols::BLOCKS_BY_RANGE_V2;
        let blocks = [
            block_of_size(WRITER_PAYLOAD_CEILING + 1),
            block_of_size(WRITER_PAYLOAD_CEILING),
            block_of_size(4096),
        ];

        let mut written = Cursor::new(Vec::new());
        block_on(encoding::write_blocks_response(
            &mut written,
            label,
            &config,
            GENESIS_VALIDATORS_ROOT,
            &blocks,
        ))
        .expect("an in-memory write");
        let read = block_on(encoding::decode_blocks_response(
            &mut Cursor::new(written.get_ref()),
            label,
            &config,
            GENESIS_VALIDATORS_ROOT,
            usize::MAX,
        ))
        .expect("the writer's own stream reads back")
        .items;

        let kept = written_by_writer(&blocks, |block| block.to_ssz().len());
        assert_eq!(kept, blocks[1..]);
        assert_eq!(read, kept);
    }
}
