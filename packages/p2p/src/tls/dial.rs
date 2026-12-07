//! The client's side of `wss://`: a dial that opens the TCP connection and runs the TLS
//! handshake on it, so that everything above it (the WebSocket upgrade, the nes session, the
//! routes) is unchanged.
//!
//! A dial knows the operator's pins ([`PeerPins`]). An address with a pin is dialled with a client
//! configuration pinned to that node id, which refuses any other key before the client signs or
//! sends anything; an address without a pin is dialled with a configuration that accepts any
//! well-formed key. Either way, a connection that finished is recorded in the node's
//! [`PeerKeys`] with the id of the key the handshake verified and whether the operator pinned it.
//!
//! A dial of a node known by id (a seed entry, a peers-list entry, a relay, a registered validator)
//! is [`wss_expecting`]: the id comes with the address, so the dial is pinned to it whatever the
//! operator's pins say, and a caller that has an id never reaches the unpinned form when a lookup
//! of the id comes back empty (there is no lookup to come back empty).
//!
//! Every dial is `wss://`. A dial that does not complete the profile is an error of the dial and
//! is not retried in the clear: this module has no other kind of connection to fall back to.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::ClientConfig;

use super::TlsError;
use super::identity::{NodeId, NodeIdentity};
use super::pins::{PeerKey, PeerKeys, PeerPins, Standing};
use super::profile::TlsProfile;
use super::session::{HANDSHAKE_LIMIT, connect};
use super::verifier::NOT_THE_PINNED_KEY;
use crate::transport::{self, Dial, Stream};

/// The client configurations of a node's dial: one that accepts any well-formed key, and one per
/// pinned address that accepts only the key of the node pinned there.
#[derive(Debug)]
pub struct DialPlan {
    unpinned: Arc<ClientConfig>,
    pinned: HashMap<IpAddr, Arc<ClientConfig>>,
    pins: Arc<PeerPins>,
}

impl DialPlan {
    /// The plan of the node `identity` under `pins`.
    pub fn new(identity: &NodeIdentity, pins: Arc<PeerPins>) -> Result<DialPlan, TlsError> {
        let unpinned = Arc::new(TlsProfile::client_unpinned(identity)?);
        let mut by_id: HashMap<NodeId, Arc<ClientConfig>> = HashMap::new();
        let mut pinned = HashMap::new();
        for (ip, id) in pins.entries() {
            let config = match by_id.get(&id) {
                Some(config) => Arc::clone(config),
                None => {
                    let config = Arc::new(TlsProfile::client_pinned(identity, id)?);
                    by_id.insert(id, Arc::clone(&config));
                    config
                }
            };
            pinned.insert(ip, config);
        }
        Ok(DialPlan {
            unpinned,
            pinned,
            pins,
        })
    }

    /// A plan of one configuration for every address and no pins.
    pub fn single(config: Arc<ClientConfig>) -> DialPlan {
        DialPlan {
            unpinned: config,
            pinned: HashMap::new(),
            pins: Arc::new(PeerPins::default()),
        }
    }

    /// The configuration to dial `ip` with.
    fn config(&self, ip: IpAddr) -> Arc<ClientConfig> {
        let pinned = self.pinned.get(&ip.to_canonical());
        Arc::clone(pinned.unwrap_or(&self.unpinned))
    }

    /// Whether `ip` has a pin.
    fn is_pinned(&self, ip: IpAddr) -> bool {
        self.pinned.contains_key(&ip.to_canonical())
    }
}

fn tcp_for(local: Option<IpAddr>) -> Dial {
    match local {
        Some(local) => transport::tcp_bound(local),
        None => transport::tcp(),
    }
}

/// Streams over TCP, each carried by a TLS handshake under `config` (a client configuration of
/// [`crate::tls::TlsProfile`]) that finishes within [`HANDSHAKE_LIMIT`]. With `local`, the socket is
/// bound to it before it connects, as [`transport::tcp_bound`] does. A refused handshake is an
/// error of the dial, like a refused connection.
///
/// A configuration pinned to a node id (`client_pinned`) refuses any other node's key before the
/// client signs anything; an unpinned one authenticates nobody.
pub fn wss(config: Arc<ClientConfig>, local: Option<IpAddr>) -> Dial {
    wss_planned(Arc::new(DialPlan::single(config)), None, local)
}

/// [`wss`] with a configuration per address from `plan`, and the verified key of each connection
/// that finished recorded in `keys`.
pub fn wss_planned(
    plan: Arc<DialPlan>,
    keys: Option<Arc<PeerKeys>>,
    local: Option<IpAddr>,
) -> Dial {
    let tcp = tcp_for(local);
    Arc::new(move |address: SocketAddr| {
        let (tcp, plan, keys) = (Arc::clone(&tcp), Arc::clone(&plan), keys.clone());
        Box::pin(async move {
            let stream = tcp(address).await?;
            let (stream, peer) = connect(plan.config(address.ip()), stream, HANDSHAKE_LIMIT)
                .await
                .map_err(|error| {
                    if let Some(keys) = &keys {
                        // A refused key does not leave an earlier one standing for the address.
                        if plan.is_pinned(address.ip()) && is_not_pinned(&error) {
                            keys.forget(address.ip());
                        }
                    }
                    refused(&plan, address, &error)
                })?;
            // A configuration pinned to the address cannot get here with another key; the check
            // is made again so that the record never says more than the pins do.
            let standing = plan.pins.judge(address.ip(), peer).map_err(|mismatch| {
                io::Error::other(format!(
                    "the key at {address} is not the one pinned to it ({})",
                    mismatch.expected
                ))
            })?;
            if let Some(keys) = &keys {
                let key = PeerKey {
                    node_id: peer,
                    standing,
                    inbound: false,
                };
                keys.record(address.ip(), key);
            }
            heartwood_kernel::debug!(
                "Opened a TLS connection to {address}: node id {peer} ({})",
                standing.as_str()
            );
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

/// A dial of a node known by id: the address and the node id the key there must hash to.
pub type DialExpecting = Arc<
    dyn Fn(
            SocketAddr,
            NodeId,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = io::Result<Box<dyn Stream>>> + Send>,
        > + Send
        + Sync,
>;

/// Streams over TCP, each carried by a TLS handshake that finishes within [`HANDSHAKE_LIMIT`] and
/// is pinned to the node id given with the address: a server presenting another key is refused
/// before the client signs or sends anything. The verified key of each connection that finished
/// is recorded in `keys` as pinned. The operator's pins are not consulted: the caller named the
/// node.
pub fn wss_expecting(
    identity: NodeIdentity,
    keys: Option<Arc<PeerKeys>>,
    local: Option<IpAddr>,
) -> DialExpecting {
    let tcp = tcp_for(local);
    let identity = Arc::new(identity);
    Arc::new(move |address: SocketAddr, expected: NodeId| {
        let (tcp, identity, keys) = (Arc::clone(&tcp), Arc::clone(&identity), keys.clone());
        Box::pin(async move {
            let config =
                Arc::new(TlsProfile::client_pinned(&identity, expected).map_err(io::Error::other)?);
            let stream = tcp(address).await?;
            let (stream, peer) = match connect(config, stream, HANDSHAKE_LIMIT).await {
                Ok(connected) => connected,
                Err(error) => {
                    if let Some(keys) = &keys
                        && is_not_pinned(&error)
                    {
                        keys.forget(address.ip());
                    }
                    heartwood_kernel::debug!("Refused the connection to {address}: {error}");
                    return Err(io::Error::other(error));
                }
            };
            // The configuration cannot get here with another key; the check is made again so that
            // the record never says more than the dial asked for.
            if peer != expected {
                return Err(io::Error::other(format!(
                    "the key at {address} is not the one its id was pinned to ({expected})"
                )));
            }
            if let Some(keys) = &keys {
                let key = PeerKey {
                    node_id: peer,
                    standing: Standing::Pinned,
                    inbound: false,
                };
                keys.record(address.ip(), key);
            }
            heartwood_kernel::debug!(
                "Opened a TLS connection to {address}: node id {peer} (pinned)"
            );
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

fn is_not_pinned(error: &TlsError) -> bool {
    error.to_string().contains(NOT_THE_PINNED_KEY)
}

/// The error of a refused handshake, with the operator told when it was a pin that refused it.
fn refused(plan: &DialPlan, address: SocketAddr, error: &TlsError) -> io::Error {
    if plan.is_pinned(address.ip()) && is_not_pinned(error) {
        heartwood_kernel::warning!(
            "Refused the connection to {address}: the node there does not have the key its node id was pinned to"
        );
    }
    io::Error::other(error.clone())
}

#[cfg(test)]
mod tests {
    use heartwood_primitives::mldsa::MlDsaSeed;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn a_pinned_address_is_pinned_in_its_mapped_form_too() {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let node = |n| NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))));
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let pins = PeerPins::new([(ip, node(2).node_id())]).unwrap();
        let plan = DialPlan::new(&node(1), Arc::new(pins)).unwrap();
        assert!(plan.is_pinned(ip) && plan.is_pinned(mapped));
        assert!(!plan.is_pinned("10.0.0.2".parse().unwrap()));
        assert!(Arc::ptr_eq(&plan.config(ip), &plan.config(mapped)));
        assert!(!Arc::ptr_eq(&plan.config(ip), &plan.unpinned));
    }
}
