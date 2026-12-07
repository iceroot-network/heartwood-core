//! The hello exchange of a dialer (`docs/spec/wire.md`, "The hello"): what it sends in the first
//! frame and how it judges the reply. It needs no chain: the forger builds one from its own
//! facts, a node from its chain (`dialer_hellos`).

use std::net::SocketAddr;
use std::sync::Arc;

use super::{HelloRefusal, LocalHello, check_hello};
use crate::node_id::NodeId;

/// Judges the bytes of an accepting side's hello.
pub type HelloCheck = Arc<dyn Fn(&[u8]) -> Result<(), HelloRefusal> + Send + Sync>;

/// What the dialing side of a connection sends as its hello and how it judges the accepting
/// side's: the payload of the first frame, and the check of the payload of the reply.
#[derive(Clone)]
pub struct HelloExchange {
    /// The bytes of the dialer's hello.
    pub send: Vec<u8>,
    /// Judges the bytes of the accepting side's hello.
    pub check: HelloCheck,
}

impl std::fmt::Debug for HelloExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelloExchange")
            .field("send", &self.send.len())
            .finish_non_exhaustive()
    }
}

impl HelloExchange {
    /// The exchange of a dialer that states `local` and expects the accepting side to be the node
    /// `expected` (the id of the key its transport authenticated). `expected` is read when the
    /// reply arrives, because a dial that is not pinned learns the id from the handshake.
    pub fn new(
        local: LocalHello,
        expected: Arc<dyn Fn() -> Option<NodeId> + Send + Sync>,
    ) -> Result<HelloExchange, HelloRefusal> {
        let send = local.to_bytes()?;
        let check = move |bytes: &[u8]| {
            let authenticated = expected().ok_or(HelloRefusal::NodeId)?;
            let remote =
                heartwood_p2p_wire::hello::decode(bytes).map_err(|_| HelloRefusal::BadHello)?;
            let accepted = check_hello(&local, &remote, authenticated)?;
            if let (true, Some((height, version))) =
                (accepted.unknown_activation, accepted.remote.next)
            {
                heartwood_kernel::warning!(
                    "The peer {authenticated} announces an activation at height {height} to protocol version {version} that this node does not know"
                );
            }
            Ok(())
        };
        Ok(HelloExchange {
            send,
            check: Arc::new(check),
        })
    }
}

/// Makes the hello exchange of a dial to an address: what the dialer states now, and how the
/// accepting side's reply is judged. `None` leaves the dial without a hello.
pub type HelloSource = Arc<dyn Fn(SocketAddr) -> Option<HelloExchange> + Send + Sync>;
