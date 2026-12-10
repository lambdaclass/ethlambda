//! prost keeps its default nesting limit in the node's build.
//!
//! prost bounds nested protobuf groups at 100 levels unless its
//! `no-recursion-limit` feature is on, and Cargo unifies features across the
//! build, so one dependency enabling it changes the default for the Waggle
//! codec too (`jemalloc_pprof`'s `pprof_util` does, which is why heap
//! profiles are converted offline, by `tooling/heap-profile`).
//!
//! These tests live in the binary's crate because only its build resolves
//! features the way the shipped node does: a test in `ethlambda-p2p` alone
//! would not see a flag another crate's dependencies turn on. They decode on
//! a small thread so that, without the limit, the run fails deterministically
//! rather than depending on the default thread stack.

use std::thread;

use asynchronous_codec::Decoder;
use bytes::BytesMut;
use ethlambda_p2p::waggle::codec::Codec;

/// Far past prost's bound of 100.
const DEPTH: usize = 18_750;

/// The decoding thread's stack; the bounded decoder needs a fraction of it.
const STACK_SIZE: usize = 1 << 20;

/// `DEPTH` nested groups of field 5, an unknown field in every message these
/// tests decode: tag `0x2b` opens one (wire type 3), `0x2c` closes it (wire
/// type 4).
fn nested_groups() -> Vec<u8> {
    let mut bytes = vec![0x2b; DEPTH];
    bytes.extend(std::iter::repeat_n(0x2c, DEPTH));
    bytes
}

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(f)
        .expect("spawn decoder thread")
        .join()
        .expect("decoder thread panicked")
}

#[test]
fn prost_keeps_its_nesting_limit() {
    let bytes = nested_groups();
    let result = on_small_stack(move || {
        <() as prost::Message>::decode(&bytes[..]).map_err(|err| err.to_string())
    });

    let err = result.expect_err("a decode past the nesting limit must fail");
    assert!(err.contains("recursion limit reached"), "{err}");
}

/// The Waggle codec rejects a frame nested past the limit. Its messages are
/// private to `ethlambda-p2p`, so this decodes `()`: the nesting sits in an
/// unknown field either way, which every message type skips the same way.
#[test]
fn a_waggle_frame_of_nested_groups_is_refused() {
    let message = nested_groups();
    let mut prefix = unsigned_varint_prefix(message.len());
    prefix.extend(message);
    let frame_len = prefix.len();
    let mut frame = BytesMut::from(&prefix[..]);

    let result = on_small_stack(move || {
        Codec::<()>::new(frame_len)
            .decode(&mut frame)
            .map(|_| ())
            .map_err(|err| err.to_string())
    });

    let err = result.expect_err("the frame must be refused");
    assert!(err.contains("recursion limit reached"), "{err}");
}

/// The unsigned-varint length prefix Waggle frames carry.
fn unsigned_varint_prefix(mut len: usize) -> Vec<u8> {
    let mut prefix = Vec::new();
    while len >= 0x80 {
        prefix.push((len as u8 & 0x7f) | 0x80);
        len >>= 7;
    }
    prefix.push(len as u8);
    prefix
}
