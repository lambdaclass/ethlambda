//! prost keeps its default nesting limit in the node's build.
//!
//! prost bounds nested protobuf groups at 100 levels unless its
//! `no-recursion-limit` feature is on, and Cargo unifies features across the
//! build, so one dependency enabling it changes the default for libp2p's
//! decoders too (`jemalloc_pprof`'s `pprof_util` does, which is why heap
//! profiles are converted offline, by `tooling/heap-profile`).
//!
//! These tests live in the binary's crate because only its build resolves
//! features the way the shipped node does: a test in `ethlambda-p2p` alone
//! would not see a flag another crate's dependencies turn on. They decode on
//! a small thread so that, without the limit, the run fails deterministically
//! rather than depending on the default thread stack.

use std::thread;

use futures::{executor::block_on, io::Cursor};
use libp2p::{core::upgrade::InboundConnectionUpgrade, identity::Keypair, noise};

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

/// libp2p's Noise responder rejects a handshake payload nested past the
/// limit: the first XX message, the initiator's 32-byte ephemeral key
/// followed by the payload.
#[test]
fn a_noise_handshake_of_nested_groups_is_refused() {
    let mut message: Vec<u8> = (0..32).collect();
    message.extend(nested_groups());
    let length = u16::try_from(message.len()).expect("fits one Noise frame");
    let mut wire = length.to_be_bytes().to_vec();
    wire.extend(message);

    let result = on_small_stack(move || {
        let config = noise::Config::new(&Keypair::generate_ed25519()).expect("noise config");
        let upgrade = config.upgrade_inbound(Cursor::new(wire), "/noise");
        block_on(upgrade).map(|_| ()).map_err(|err| err.to_string())
    });

    assert!(result.is_err(), "the handshake must be refused");
}
