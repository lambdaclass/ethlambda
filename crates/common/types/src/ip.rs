//! Which IP addresses are on the public internet: asked of the ones a stranger
//! names (a builder's URL, a node record) before this node connects to them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is an address on the public internet: not loopback, private,
/// link-local, shared (CGNAT), documentation, benchmarking, multicast,
/// broadcast or otherwise reserved. An IPv6 address that embeds an IPv4 one
/// (IPv4-mapped, -compatible or -translated, NAT64's well-known prefix) is
/// judged by the address it embeds, so `::ffff:127.0.0.1` is loopback.
///
/// Deliberately conservative: a prefix that is rarely if ever a peer's or a
/// builder's (6to4, the IETF protocol block `2001::/23`, SRv6 SIDs) is refused
/// rather than reasoned about.
pub fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_v4(ip),
        IpAddr::V6(ip) => is_global_v6(ip),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0 // "this network", the unspecified address among it
        || a == 10 // private
        || (a == 100 && (64..=127).contains(&b)) // shared address space (CGNAT)
        || a == 127 // loopback
        || (a == 169 && b == 254) // link-local, where cloud metadata services sit
        || (a == 172 && (16..=31).contains(&b)) // private
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation (TEST-NET-1)
        || (a == 192 && b == 88 && c == 99) // 6to4 relay anycast
        || (a == 192 && b == 168) // private
        || (a == 198 && (b == 18 || b == 19)) // benchmarking (RFC 2544)
        || (a == 198 && b == 51 && c == 100) // documentation (TEST-NET-2)
        || (a == 203 && b == 0 && c == 113) // documentation (TEST-NET-3)
        || a >= 224; // multicast, reserved, and the broadcast address
    !reserved
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if let Some(embedded) = embedded_ipv4(ip) {
        return is_global_v4(embedded);
    }
    let segments = ip.segments();
    let first = segments[0];
    let reserved = ip.is_unspecified()
        || ip.is_loopback()
        || (first == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001) // local-use NAT64
        || (first == 0x0100 && segments[1..4] == [0, 0, 0]) // discard-only
        || (first == 0x2001 && segments[1] < 0x0200) // IETF protocol assignments, Teredo
        || (first == 0x2001 && segments[1] == 0x0db8) // documentation
        || first == 0x2002 // 6to4
        || (first == 0x3fff && segments[1] < 0x1000) // documentation (RFC 9637)
        || first == 0x5f00 // SRv6 SIDs
        || (first & 0xfe00) == 0xfc00 // unique local
        || (first & 0xffc0) == 0xfe80 // link-local
        || (first & 0xffc0) == 0xfec0 // site-local (deprecated)
        || (first & 0xff00) == 0xff00; // multicast
    !reserved
}

/// The IPv4 address an IPv6 one carries in its last 32 bits, for the forms
/// that route to it: IPv4-mapped `::ffff:0:0/96`, IPv4-translated
/// `::ffff:0:0:0/96`, the deprecated IPv4-compatible `::/96` (which `::` and
/// `::1` fall in too, both judged non-global either way) and NAT64's
/// `64:ff9b::/96`.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    let carries_ipv4 = (segments[..5] == [0; 5] && segments[5] == 0xffff)
        || (segments[..4] == [0; 4] && segments[4] == 0xffff && segments[5] == 0)
        || segments[..6] == [0; 6]
        || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0; 4]);
    carries_ipv4.then(|| {
        let [.., high, low] = segments;
        Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_are_routable() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.169.0.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_globally_routable(ip), "{ip}");
        }
    }

    #[test]
    fn private_and_reserved_addresses_are_not() {
        for ip in [
            // IPv4
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2002:c000:0201::1",
            "3fff::1",
            "5f00::1",
            "100::1",
            "64:ff9b:1::1",
            // IPv6 forms embedding a non-global IPv4 address
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:192.168.0.1",
            "::127.0.0.1",
            "64:ff9b::a00:1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_globally_routable(ip), "{ip}");
        }
    }
}
