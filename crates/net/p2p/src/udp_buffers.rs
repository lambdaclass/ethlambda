//! Larger kernel buffers for the QUIC listener's UDP socket.
//!
//! Every QUIC peer shares that one socket (libp2p dials from it too), and at
//! the usual Linux default of 208 KiB a burst overflows it: the kernel drops
//! what does not fit, and QUIC takes each drop for congestion.
//!
//! libp2p-quic 0.14 opens the socket itself and has no option for its size, so
//! it is looked up among this process's descriptors once libp2p has bound it.
//! Replace this module with the option once a release has it
//! (libp2p/rust-libp2p#6936).

use std::io;
use std::net::SocketAddr;
use std::os::fd::{BorrowedFd, RawFd};

use socket2::{Domain, Socket, Type};
use tracing::{info, warn};

/// Bytes asked for in each direction, the size Silver uses. A ceiling on what
/// may queue, not an allocation.
const BUFFER_SIZE: usize = 32 * 1024 * 1024;

/// What the OS reports for a socket granted all of [`BUFFER_SIZE`]: Linux
/// doubles a requested size, to leave room for its own bookkeeping.
const FULL_SIZE: usize = if cfg!(target_os = "linux") {
    2 * BUFFER_SIZE
} else {
    BUFFER_SIZE
};

type Getter = fn(&Socket) -> io::Result<usize>;
type Setter = fn(&Socket, usize) -> io::Result<()>;

/// Raises both buffers of the UDP socket bound to `addr` as far as the OS
/// allows. The node works without it, so a failure is only logged.
pub(crate) fn enlarge(addr: SocketAddr) {
    // Port 0 has the OS pick the port, so `addr` does not name the socket.
    if addr.port() == 0 {
        return;
    }
    let sizes = find_udp_socket(addr).and_then(|socket| {
        let recv = raise(
            &socket,
            Socket::recv_buffer_size,
            Socket::set_recv_buffer_size,
        )?;
        let send = raise(
            &socket,
            Socket::send_buffer_size,
            Socket::set_send_buffer_size,
        )?;
        Ok((recv, send))
    });
    match sizes {
        Ok((recv, send)) if recv.min(send) < FULL_SIZE => warn!(
            recv,
            send,
            wanted = FULL_SIZE,
            "QUIC socket buffers are below the wanted size, so bursts may drop packets; \
             raise the OS limit (net.core.rmem_max and net.core.wmem_max on Linux)"
        ),
        Ok((recv, send)) => info!(recv, send, "QUIC socket buffers set"),
        Err(err) => warn!(%err, "Failed to enlarge the QUIC socket buffers"),
    }
}

/// Raises one buffer towards [`BUFFER_SIZE`] and returns its size afterwards.
///
/// The size is tried on a scratch socket first. Linux cuts a request to its
/// limit without saying so, which would shrink a socket whose default an
/// operator had set above that limit, and it could not be grown back.
fn raise(socket: &Socket, get: Getter, set: Setter) -> io::Result<usize> {
    let scratch = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    let mut size = BUFFER_SIZE;
    // macOS refuses a size over its limit instead of cutting it.
    while let Err(err) = set(&scratch, size) {
        size /= 2;
        if size == 0 {
            return Err(err);
        }
    }
    if get(&scratch)? > get(socket)? {
        set(socket, size)?;
    }
    get(socket)
}

/// A duplicate of this process's descriptor for the UDP socket bound to
/// `addr`. Options set on it apply to the original.
fn find_udp_socket(addr: SocketAddr) -> io::Result<Socket> {
    for entry in std::fs::read_dir("/dev/fd")? {
        let Some(fd) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<RawFd>().ok())
        else {
            continue;
        };
        // SAFETY: the descriptor is only borrowed to duplicate it. If another
        // thread closed it since the listing, that fails or duplicates
        // whatever took its number, and the checks below run on the duplicate.
        let Ok(fd) = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned() else {
            continue;
        };
        let socket = Socket::from(fd);
        let bound_to = socket.local_addr().ok().and_then(|bound| bound.as_socket());
        if bound_to == Some(addr) && socket.r#type().is_ok_and(|kind| kind == Type::DGRAM) {
            return Ok(socket);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no UDP socket of this process is bound to {addr}"),
    ))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, UdpSocket};

    use super::*;

    fn free_udp_addr() -> SocketAddr {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .expect("a free port")
    }

    /// Pins what [`enlarge`] relies on: libp2p has bound the socket by the
    /// time `listen_on` returns, and it can be found by its address.
    #[tokio::test]
    async fn the_quic_listener_is_found_and_enlarged() {
        let addr = free_udp_addr();
        let mut swarm = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_quic()
            .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)
            .expect("a behaviour")
            .build();
        let listen_addr = format!("/ip4/{}/udp/{}/quic-v1", addr.ip(), addr.port());
        swarm
            .listen_on(listen_addr.parse().expect("a multiaddr"))
            .expect("the port is free");

        let socket = find_udp_socket(addr).expect("libp2p's socket");
        socket.set_recv_buffer_size(8 * 1024).expect("a small size");
        socket.set_send_buffer_size(8 * 1024).expect("a small size");
        let small = (
            socket.recv_buffer_size().expect("a size"),
            socket.send_buffer_size().expect("a size"),
        );

        enlarge(addr);

        assert!(socket.recv_buffer_size().expect("a size") > small.0);
        assert!(socket.send_buffer_size().expect("a size") > small.1);
    }

    #[test]
    fn a_buffer_the_os_would_not_grow_is_left_alone() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("a socket");
        let before = socket.recv_buffer_size().expect("a size");
        // Reports the socket as already at the largest size there is.
        raise(&socket, |_| Ok(usize::MAX), Socket::set_recv_buffer_size).expect("nothing to do");
        assert_eq!(socket.recv_buffer_size().expect("a size"), before);
    }

    #[test]
    fn only_the_socket_bound_to_the_address_matches() {
        let addr = free_udp_addr();
        assert!(find_udp_socket(addr).is_err());
        // Same address and port, but TCP.
        let _tcp = std::net::TcpListener::bind(addr).expect("the TCP port is free");
        assert!(find_udp_socket(addr).is_err());
        let _udp = UdpSocket::bind(addr).expect("the UDP port is free");
        assert!(find_udp_socket(addr).is_ok());
    }
}
