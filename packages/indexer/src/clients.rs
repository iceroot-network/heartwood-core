//! The per-client share of the server's places.
//!
//! One anonymous client must not take a shared resource of the server away from every other one:
//! the connection places, the event-stream places and the places that read the index. [`Clients`]
//! counts, per client, the connections it holds, the event streams it has open and the requests it
//! has in flight, and refuses one more of a kind at the client's share. A client is an IPv4
//! address or an IPv6 /64 prefix (an IPv4-mapped IPv6 address counts as its IPv4 one), the same key
//! the relay's connection limits use.
//!
//! The counts are of the peer address of the connection. A server behind an operator's proxy sees
//! the proxy's address for every client. When the proxy is in [`ClientLimits::trusted_proxies`],
//! a request it brings is counted against the client its `X-Forwarded-For` header reports
//! ([`Clients::client_of`], the relay API's reading); a peer in [`ClientLimits::exempt`] is not
//! counted at all, and the operator's proxy then holds the per-client bounds for its own clients.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// The heavy reads one client may have in flight at once (see [`Kind::Heavy`]). A fixed bound,
/// not an option: one client never holds more than one of the places for reads that cost the
/// chain.
pub const HEAVY_PER_CLIENT: usize = 1;

/// The share of one client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientLimits {
    /// The connections one client may hold at once; one more is closed at once.
    pub connections: usize,
    /// The event streams one client may have open at once; one more is answered `unavailable`.
    pub streams: usize,
    /// The requests one client may have in flight at once (running a read of the index); one more
    /// is answered `unavailable`. The default is below the index's four read connections, so one
    /// client never takes them all.
    pub requests: usize,
    /// Peers that are not counted: the trusted proxies of the operator.
    pub exempt: Vec<IpAddr>,
    /// The operator's proxies whose `X-Forwarded-For` names the client: a request that comes
    /// through one counts against the client it reports ([`Clients::client_of`]), and a connection
    /// from one is not counted against a client's connections (it carries many clients; it still
    /// takes one of the server's places). None by default.
    pub trusted_proxies: Vec<IpAddr>,
}

impl Default for ClientLimits {
    fn default() -> ClientLimits {
        ClientLimits {
            connections: 64,
            streams: 8,
            requests: 3,
            exempt: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            trusted_proxies: Vec::new(),
        }
    }
}

/// What a client holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An open connection.
    Connection,
    /// An open event stream.
    Stream,
    /// A request in flight.
    Request,
    /// A heavy read in flight (a search that is not narrowed by a key, a list that starts deep,
    /// the holders of an asset, the key history of an account, and the routes that read or measure
    /// the history of a validator): a
    /// request that is also counted under [`Kind::Request`]. The share is [`HEAVY_PER_CLIENT`].
    Heavy,
}

/// The key of a client: an IPv4 address, or the first 64 bits of an IPv6 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    V4(Ipv4Addr),
    V6Prefix(u64),
}

fn key_of(address: IpAddr) -> Key {
    match address.to_canonical() {
        IpAddr::V4(v4) => Key::V4(v4),
        IpAddr::V6(v6) => {
            let [a, b, c, d, e, f, g, h, ..] = v6.octets();
            Key::V6Prefix(u64::from_be_bytes([a, b, c, d, e, f, g, h]))
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Held {
    connections: usize,
    streams: usize,
    requests: usize,
    heavy: usize,
}

impl Held {
    fn of(&mut self, kind: Kind) -> &mut usize {
        match kind {
            Kind::Connection => &mut self.connections,
            Kind::Stream => &mut self.streams,
            Kind::Request => &mut self.requests,
            Kind::Heavy => &mut self.heavy,
        }
    }

    fn is_empty(&self) -> bool {
        self.connections == 0 && self.streams == 0 && self.requests == 0 && self.heavy == 0
    }
}

/// The counts of every client.
#[derive(Debug)]
pub struct Clients {
    limits: ClientLimits,
    exempt: Vec<IpAddr>,
    held: Mutex<HashMap<Key, Held>>,
}

impl Clients {
    /// A table under `limits`.
    pub fn new(limits: ClientLimits) -> Arc<Clients> {
        let exempt = limits.exempt.iter().map(|ip| ip.to_canonical()).collect();
        Arc::new(Clients {
            limits,
            exempt,
            held: Mutex::new(HashMap::new()),
        })
    }

    fn share(&self, kind: Kind) -> usize {
        match kind {
            Kind::Connection => self.limits.connections,
            Kind::Stream => self.limits.streams,
            Kind::Request => self.limits.requests,
            Kind::Heavy => HEAVY_PER_CLIENT,
        }
    }

    /// The client a request from the connection at `peer` counts against, given the joined
    /// `X-Forwarded-For` lines `forwarded`: the peer, or behind a trusted proxy the nearest
    /// address that is not one (`heartwood_kernel::ip::client_address`).
    pub fn client_of(&self, peer: IpAddr, forwarded: Option<&str>) -> IpAddr {
        heartwood_kernel::ip::client_address(peer, forwarded, &self.limits.trusted_proxies)
    }

    /// One more of `kind` for the client at `ip`: `Err` when the client holds its share, `Ok(None)`
    /// for an exempt peer (and for a connection from a trusted proxy), and the slot (released when
    /// dropped) otherwise.
    pub fn take(self: &Arc<Self>, ip: IpAddr, kind: Kind) -> Result<Option<Slot>, Refused> {
        let ip = ip.to_canonical();
        let proxy = || (self.limits.trusted_proxies.iter()).any(|p| p.to_canonical() == ip);
        if self.exempt.contains(&ip) || (kind == Kind::Connection && proxy()) {
            return Ok(None);
        }
        let key = key_of(ip);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(key).or_default().of(kind);
        if *count >= self.share(kind) {
            // An entry that was only made for this look is not kept.
            if held.get(&key).is_some_and(Held::is_empty) {
                held.remove(&key);
            }
            return Err(Refused);
        }
        *count = count.saturating_add(1);
        Ok(Some(Slot {
            clients: Arc::clone(self),
            key,
            kind,
        }))
    }

    /// The key of the client at `ip`, or none for an exempt peer (a trusted proxy, which is not
    /// counted).
    pub(crate) fn counted_key(&self, ip: IpAddr) -> Option<Key> {
        if self.exempt.contains(&ip.to_canonical()) {
            None
        } else {
            Some(key_of(ip))
        }
    }

    /// The clients that hold something now.
    pub fn clients(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The client holds its share of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// One count of a client, released when dropped.
#[derive(Debug)]
pub struct Slot {
    clients: Arc<Clients>,
    key: Key,
    kind: Kind,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = (self.clients.held)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = held.get_mut(&self.key) {
            let count = entry.of(self.kind);
            *count = count.saturating_sub(1);
            if entry.is_empty() {
                held.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn table(connections: usize, streams: usize, requests: usize) -> Arc<Clients> {
        Clients::new(ClientLimits {
            connections,
            streams,
            requests,
            exempt: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            trusted_proxies: Vec::new(),
        })
    }

    #[test]
    fn a_client_is_refused_at_its_share_of_a_kind_and_other_kinds_and_clients_are_not() {
        let clients = table(2, 1, 1);
        let first = clients.take(ip(1), Kind::Stream).unwrap();
        assert!(first.is_some());
        assert_eq!(clients.take(ip(1), Kind::Stream).unwrap_err(), Refused);
        assert!(clients.take(ip(1), Kind::Request).is_ok());
        assert!(clients.take(ip(2), Kind::Stream).is_ok());
        drop(first);
        assert!(clients.take(ip(1), Kind::Stream).is_ok());
    }

    #[test]
    fn a_client_has_one_heavy_read_whatever_its_other_shares_are() {
        let clients = table(2, 1, 5);
        let first = clients.take(ip(1), Kind::Heavy).unwrap();
        assert!(first.is_some());
        assert_eq!(clients.take(ip(1), Kind::Heavy).unwrap_err(), Refused);
        assert!(clients.take(ip(1), Kind::Request).is_ok());
        assert!(clients.take(ip(2), Kind::Heavy).is_ok());
        drop(first);
        assert!(clients.take(ip(1), Kind::Heavy).is_ok());
    }

    #[test]
    fn a_released_slot_leaves_no_entry_behind() {
        let clients = table(1, 1, 1);
        let slot = clients.take(ip(1), Kind::Connection).unwrap();
        assert_eq!(clients.clients(), 1);
        assert!(clients.take(ip(1), Kind::Connection).is_err());
        drop(slot);
        assert_eq!(clients.clients(), 0);
        // A refusal for a kind the client holds none of leaves nothing either.
        let none = table(0, 0, 0);
        assert!(none.take(ip(1), Kind::Stream).is_err());
        assert_eq!(none.clients(), 0);
    }

    #[test]
    fn an_exempt_peer_is_not_counted() {
        let clients = table(1, 1, 1);
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..5 {
            assert!(clients.take(local, Kind::Stream).unwrap().is_none());
        }
        // The IPv4-mapped form of an exempt address is the same peer.
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(clients.take(mapped, Kind::Stream).unwrap().is_none());
    }

    #[test]
    fn a_trusted_proxys_connections_are_not_counted_but_the_clients_it_reports_are() {
        let proxy = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let clients = Clients::new(ClientLimits {
            trusted_proxies: vec![proxy],
            ..table(1, 1, 1).limits.clone()
        });
        // The proxy carries many clients: its connections are not one client's.
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        for peer in [proxy, proxy, mapped] {
            assert!(clients.take(peer, Kind::Connection).unwrap().is_none());
        }
        // A request through it counts against the client it reports, each on its own.
        let one = clients.client_of(proxy, Some("198.51.100.1"));
        let two = clients.client_of(mapped, Some("198.51.100.2"));
        assert_eq!((one, two), (ip_of("198.51.100.1"), ip_of("198.51.100.2")));
        let held = clients.take(one, Kind::Heavy).unwrap();
        assert!(held.is_some());
        assert!(clients.take(two, Kind::Heavy).unwrap().is_some());
        assert_eq!(clients.take(one, Kind::Heavy).unwrap_err(), Refused);
        // Another peer's header is not read, and its connections are counted.
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(clients.client_of(other, Some("198.51.100.3")), other);
        let first = clients.take(other, Kind::Connection).unwrap();
        assert!(clients.take(other, Kind::Connection).is_err());
        drop((held, first));
    }

    fn ip_of(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_ipv6_client_is_its_64_prefix_and_a_mapped_ipv4_one_is_its_ipv4_address() {
        let clients = table(1, 1, 1);
        let a: Ipv6Addr = "2001:db8:0:1::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:0:1:ffff::2".parse().unwrap();
        let other: Ipv6Addr = "2001:db8:0:2::1".parse().unwrap();
        let held = clients.take(IpAddr::V6(a), Kind::Stream).unwrap();
        assert!(clients.take(IpAddr::V6(b), Kind::Stream).is_err());
        assert!(clients.take(IpAddr::V6(other), Kind::Stream).is_ok());
        let v4 = clients.take(ip(7), Kind::Stream).unwrap();
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        assert!(clients.take(mapped, Kind::Stream).is_err());
        drop((held, v4));
    }
}
