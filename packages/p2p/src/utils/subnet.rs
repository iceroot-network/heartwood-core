//! The reference's subnet test of `maxSameSubnetPeers`, and the subnet keys of the node's own tables.

use std::net::IpAddr;

/// Whether `a` and `b` are IPv4 addresses in the same /24 (`cidr(a/24) === cidr(b/24)`); IPv6
/// addresses, IPv4-mapped ones included, never share one.
pub fn same_subnet(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let ([a1, a2, a3, _], [b1, b2, b3, _]) = (a.octets(), b.octets());
            (a1, a2, a3) == (b1, b2, b3)
        }
        _ => false,
    }
}

/// The subnet of `ip` as an address: its /24 of IPv4 (an IPv4-mapped address as IPv4), or the first
/// `groups` of the eight 16-bit groups of IPv6, the rest zero.
pub fn prefix(ip: IpAddr, groups: usize) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            let mut kept = v6.segments();
            kept.iter_mut().skip(groups).for_each(|group| *group = 0);
            IpAddr::from(kept)
        }
    }
}
