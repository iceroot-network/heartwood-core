//! The hello exchange of a dialer (`docs/spec/wire.md`, "The hello"): what it sends in the first
//! frame and how it judges the reply. It needs no chain: the forger builds one from its own
//! facts, a node from its chain (`dialer_hellos`).

use std::net::SocketAddr;
use std::sync::Arc;

use heartwood_crypto::Milestones;
use heartwood_p2p_wire::hello::Hello;

use super::{HelloRefusal, LocalHello, check_hello};
use crate::node_id::NodeId;

/// What a dialer's note of an accepting side's hello found: the count of the activation it
/// announces, when this node does not know it (`crate::activation_record`).
#[cfg(feature = "node")]
pub(super) type Announced = crate::activation_record::Announced;
/// Without the node's parts there is nothing to count.
#[cfg(not(feature = "node"))]
pub(super) type Announced = std::convert::Infallible;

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
    /// Whether the last accepted hello still meets the local network requirements.
    pub current: Arc<dyn Fn() -> bool + Send + Sync>,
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
        Self::checked(local, None, expected, |_, _| None, |_| Ok(()))
    }

    /// The exchange of [`HelloExchange::new`] whose accepting side's hello is judged against the
    /// dialer's milestones as well, when it has them ([`super::check_hello`]), is also passed to
    /// `note` once it parses, accepted or not (the note judges the key and the chain itself), and
    /// must pass `gate` after the checks of the hello.
    pub(super) fn checked(
        local: LocalHello,
        schedule: Option<Milestones>,
        expected: Arc<dyn Fn() -> Option<NodeId> + Send + Sync>,
        note: impl Fn(NodeId, &Hello) -> Option<Announced> + Send + Sync + 'static,
        gate: impl Fn(&Hello) -> Result<(), HelloRefusal> + Send + Sync + 'static,
    ) -> Result<HelloExchange, HelloRefusal> {
        let send = local.to_bytes()?;
        let check = move |bytes: &[u8]| {
            let authenticated = expected().ok_or(HelloRefusal::NodeId)?;
            let remote =
                heartwood_p2p_wire::hello::decode(bytes).map_err(|_| HelloRefusal::BadHello)?;
            let counted = note(authenticated, &remote);
            let accepted = check_hello(schedule.as_ref(), &local, &remote, authenticated)?;
            gate(&remote)?;
            accepted.warn_activation(authenticated, counted);
            Ok(())
        };
        Ok(HelloExchange {
            send,
            check: Arc::new(check),
            current: Arc::new(|| true),
        })
    }
}

/// Makes the hello exchange of a dial to an address: what the dialer states now, and how the
/// accepting side's reply is judged. `None` leaves the dial without a hello.
pub type HelloSource = Arc<dyn Fn(SocketAddr) -> Option<HelloExchange> + Send + Sync>;
