//! The inbound caps of a subnet, a /24 (IPv4) or a /48 (IPv6). Three limits hold for the
//! connections admitted from one subnet at the same time:
//!
//! - at most `maxSameSubnetPeers` addresses hold sockets (256). An address that already holds one
//!   may open another, so this cap counts addresses, not sockets. The reference has no such cap;
//!   a network whose honest nodes never put 256 addresses in one subnet sees no difference;
//! - at most `maxSubnetConnections` sockets are open or opening (256);
//! - at most [`SubnetLimits::per_address`] sockets of one address are open or opening (8; an IPv6
//!   address is counted as its /64). The
//!   reference held one socket per address; the session rule of the ban hammer is one session per
//!   node id, so an address may hold several, and this cap keeps a single host from holding all
//!   of its subnet's room (and, at 40 MiB of unwritten bytes a socket, several GiB);
//! - at most `maxSubnetHandshakes` sockets are still in their handshake, TLS and HTTP upgrade
//!   together (32): a flood from one block of addresses holds this many handshakes, and the
//!   signatures and key exchanges they cost, at once and no more.
//!
//! One more limit holds for the node as a whole: at most `maxInboundConnections` sockets are open
//! or opening from all addresses together (512), of which `reservedInboundConnections` (128) are
//! kept for the addresses of known peers, so that a flood from many subnets cannot hold every
//! socket and every file descriptor of the node and still leave its known peers room.
//!
//! The forger's addresses are counted in all three but never refused by any of them (the caller
//! admits them with [`InboundCaps::admit_forger`]): a block full of strangers must not keep the
//! node's own forger out.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// The address the caps count an address by: an IPv4 address as it is, an IPv6 address as its /64
/// (the smallest block one subscriber holds), like the handshake limits.
fn source(ip: IpAddr) -> IpAddr {
    super::handshake_limit::source(ip)
}

/// The subnet of an address: its /24 (IPv4, an IPv4-mapped address as IPv4) or its /48.
fn subnet(ip: IpAddr) -> IpAddr {
    crate::utils::subnet::prefix(ip, 3)
}

/// The limits a subnet's connections are held to besides the cap on addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetLimits {
    /// The most sockets open or opening at once.
    pub connections: usize,
    /// The most sockets in their handshake at once.
    pub handshakes: usize,
    /// The most sockets open or opening from one address at once.
    pub per_address: usize,
}

impl Default for SubnetLimits {
    fn default() -> SubnetLimits {
        SubnetLimits {
            connections: 256,
            handshakes: 32,
            per_address: 8,
        }
    }
}

/// Which cap refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapRefusal {
    /// The subnet has the most addresses with sockets.
    Addresses,
    /// The subnet has the most sockets.
    Connections,
    /// The address has the most sockets.
    PerAddress,
    /// The subnet has the most handshakes under way.
    Handshakes,
    /// The node holds the most inbound sockets it keeps for this kind of address.
    Total,
}

impl CapRefusal {
    /// What the log says of the refusal.
    pub fn as_str(self) -> &'static str {
        match self {
            CapRefusal::Addresses => "its subnet is at its cap of addresses",
            CapRefusal::Connections => "its subnet is at its cap of connections",
            CapRefusal::PerAddress => "its address is at its cap of connections",
            CapRefusal::Handshakes => "its subnet is at its cap of handshakes",
            CapRefusal::Total => "the node is at its cap of inbound connections",
        }
    }
}

/// What a subnet holds.
#[derive(Debug, Default)]
struct Held {
    /// The admitted sockets of each address.
    addresses: HashMap<IpAddr, usize>,
    /// The admitted sockets: the sum of `addresses`.
    connections: usize,
    /// The admitted sockets that have not finished their handshake.
    handshakes: usize,
    /// The attempts of each address that wait for the room an eviction makes them (see
    /// [`InboundCaps::wait_for_room`]).
    waiting: HashMap<IpAddr, usize>,
}

impl Held {
    /// Whether the subnet holds nothing and nobody of it waits: its entry may go.
    fn is_empty(&self) -> bool {
        self.addresses.is_empty() && self.handshakes == 0 && self.waiting.is_empty()
    }
}

/// Who asks to be admitted: a stranger (with the limits on sockets and handshakes, or without),
/// the address of a known peer (with them, and with the room the node keeps for it) or the
/// forger.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    Stranger(bool),
    Known,
    Forger,
}

/// The sockets by subnet, and all of them.
#[derive(Debug, Default)]
struct Sockets {
    subnets: HashMap<IpAddr, Held>,
    /// The admitted sockets of every subnet: the sum of their `connections`.
    total: usize,
}

/// The most sockets the node holds in all, and how many of them only a known peer may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotalLimit {
    /// The most sockets open or opening at once.
    pub connections: usize,
    /// The part of `connections` kept for known peers and the forger.
    pub reserved: usize,
}

impl Default for TotalLimit {
    fn default() -> TotalLimit {
        TotalLimit {
            connections: 512,
            reserved: 128,
        }
    }
}

/// The inbound sockets by subnet and address.
#[derive(Debug)]
pub struct InboundCaps {
    max_same_subnet: usize,
    limits: SubnetLimits,
    total: TotalLimit,
    sockets: Mutex<Sockets>,
}

impl InboundCaps {
    /// Caps of `max_same_subnet` addresses per subnet and the default limits.
    pub fn new(max_same_subnet: usize) -> InboundCaps {
        InboundCaps::with_limits(max_same_subnet, SubnetLimits::default())
    }

    /// Caps of `max_same_subnet` addresses per subnet and `limits`, and no limit on all sockets.
    pub fn with_limits(max_same_subnet: usize, limits: SubnetLimits) -> InboundCaps {
        let total = TotalLimit {
            connections: usize::MAX,
            reserved: 0,
        };
        InboundCaps {
            max_same_subnet,
            limits,
            total,
            sockets: Mutex::default(),
        }
    }

    /// These caps with the limit on all sockets `total`.
    pub fn with_total(mut self, total: TotalLimit) -> InboundCaps {
        self.total = total;
        self
    }

    /// Admit a socket from `ip`; false when its subnet has the most addresses already and `ip` is
    /// not among them. Only the cap on addresses; see [`InboundCaps::admit_limited`].
    pub fn admit(&self, ip: IpAddr) -> bool {
        self.try_admit(ip, Who::Stranger(false)).is_ok()
    }

    /// [`InboundCaps::admit`] with the limits on sockets and handshakes too, and the cap that
    /// refused. An admitted socket counts as in its handshake until [`InboundCaps::handshaken`].
    pub fn admit_limited(&self, ip: IpAddr) -> Result<(), CapRefusal> {
        self.try_admit(ip, Who::Stranger(true))
    }

    /// [`InboundCaps::admit_limited`] for the address of a known peer, which may also use the
    /// room the limit on all sockets keeps for it.
    pub fn admit_known(&self, ip: IpAddr) -> Result<(), CapRefusal> {
        self.try_admit(ip, Who::Known)
    }

    /// The admission of the forger's address: always. The socket is counted in the block's
    /// addresses and connections, so that strangers see the room it takes, and is never refused
    /// for them nor counted as a handshake.
    pub fn admit_forger(&self, ip: IpAddr) {
        let _ = self.try_admit(ip, Who::Forger);
    }

    fn try_admit(&self, ip: IpAddr, who: Who) -> Result<(), CapRefusal> {
        let ip = source(ip);
        let limited = matches!(who, Who::Stranger(true) | Who::Known);
        let forger = who == Who::Forger;
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        let Sockets { subnets, total } = &mut *sockets;
        let kept = if who == Who::Known {
            0
        } else {
            self.total.reserved
        };
        if limited && *total >= self.total.connections.saturating_sub(kept) {
            return Err(CapRefusal::Total);
        }
        let held = subnets.entry(subnet(ip)).or_default();
        let known = held.addresses.contains_key(&ip);
        if !forger && !known && held.addresses.len() >= self.max_same_subnet {
            return Err(CapRefusal::Addresses);
        }
        let at_address = held.addresses.get(&ip).copied().unwrap_or_default();
        if limited && at_address >= self.limits.per_address {
            return Err(CapRefusal::PerAddress);
        }
        if limited && held.connections >= self.limits.connections {
            return Err(CapRefusal::Connections);
        }
        if limited && held.handshakes >= self.limits.handshakes {
            return Err(CapRefusal::Handshakes);
        }
        let count = held.addresses.entry(ip).or_default();
        *count = count.saturating_add(1);
        held.connections = held.connections.saturating_add(1);
        *total = total.saturating_add(1);
        if limited {
            held.handshakes = held.handshakes.saturating_add(1);
        }
        Ok(())
    }

    /// A socket from `ip` that was admitted with [`InboundCaps::admit_limited`] finished its
    /// handshake, or failed it.
    pub fn handshaken(&self, ip: IpAddr) {
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = sockets.subnets.get_mut(&subnet(ip)) {
            held.handshakes = held.handshakes.saturating_sub(1);
        }
    }

    /// A socket from `ip` that was admitted closed.
    pub fn release(&self, ip: IpAddr) {
        let ip = source(ip);
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        let key = subnet(ip);
        let Sockets { subnets, total } = &mut *sockets;
        let Some(held) = subnets.get_mut(&key) else {
            return;
        };
        if let Some(count) = held.addresses.get_mut(&ip) {
            *count = count.saturating_sub(1);
            held.connections = held.connections.saturating_sub(1);
            *total = total.saturating_sub(1);
            if *count == 0 {
                held.addresses.remove(&ip);
            }
        }
        if held.is_empty() {
            subnets.remove(&key);
        }
    }

    /// Whether a stranger from `ip` that [`InboundCaps::admit_limited`] refused for
    /// [`CapRefusal::Total`] may make room for itself by an eviction: only when every other cap
    /// would admit it, counting the attempts of its address and subnet that already wait for room
    /// as admitted. So one address makes room for no more sockets than it may hold, and an attempt
    /// that would be refused anyway takes nobody's place. The attempt waits until the [`Waiting`]
    /// is dropped; the total cap is not checked (it is why the attempt waits).
    pub fn wait_for_room(&self, ip: IpAddr) -> Result<Waiting<'_>, CapRefusal> {
        let ip = source(ip);
        let key = subnet(ip);
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        let held = sockets.subnets.entry(key).or_default();
        let refusal = self.refusal_of_a_waiter(held, ip);
        if let Some(refusal) = refusal {
            if held.is_empty() {
                sockets.subnets.remove(&key);
            }
            return Err(refusal);
        }
        let count = held.waiting.entry(ip).or_default();
        *count = count.saturating_add(1);
        let in_subnet = held.waiting.values().sum();
        Ok(Waiting {
            caps: self,
            ip,
            in_subnet,
        })
    }

    /// The cap other than the total that refuses one more attempt from `ip` (a source) in `held`,
    /// counting the attempts that wait for room as admitted.
    fn refusal_of_a_waiter(&self, held: &Held, ip: IpAddr) -> Option<CapRefusal> {
        let waiting_here = held.waiting.get(&ip).copied().unwrap_or_default();
        let waiting: usize = held.waiting.values().sum();
        let waiting_only = held
            .waiting
            .keys()
            .filter(|address| !held.addresses.contains_key(*address))
            .count();
        let known = held.addresses.contains_key(&ip) || waiting_here > 0;
        let addresses = held.addresses.len().saturating_add(waiting_only);
        let at_address = held.addresses.get(&ip).copied().unwrap_or_default();
        if !known && addresses >= self.max_same_subnet {
            Some(CapRefusal::Addresses)
        } else if at_address.saturating_add(waiting_here) >= self.limits.per_address {
            Some(CapRefusal::PerAddress)
        } else if held.connections.saturating_add(waiting) >= self.limits.connections {
            Some(CapRefusal::Connections)
        } else if held.handshakes.saturating_add(waiting) >= self.limits.handshakes {
            Some(CapRefusal::Handshakes)
        } else {
            None
        }
    }

    fn done_waiting(&self, ip: IpAddr) {
        let key = subnet(ip);
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(held) = sockets.subnets.get_mut(&key) else {
            return;
        };
        if let Some(count) = held.waiting.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.waiting.remove(&ip);
            }
        }
        if held.is_empty() {
            sockets.subnets.remove(&key);
        }
    }
}

/// An attempt that waits for the room an eviction makes it (see [`InboundCaps::wait_for_room`]);
/// it stops waiting when dropped.
#[derive(Debug)]
pub struct Waiting<'a> {
    caps: &'a InboundCaps,
    ip: IpAddr,
    in_subnet: usize,
}

impl Waiting<'_> {
    /// The attempts of the subnet that waited for room when this one began to, this one included.
    pub fn in_subnet(&self) -> usize {
        self.in_subnet
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.caps.done_waiting(self.ip);
    }
}
