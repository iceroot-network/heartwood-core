//! The hello of a server session (`docs/spec/wire.md`, "The hello" and "Validator check").
//!
//! A server whose [`super::wire::Wire`] carries a [`HelloIdentity`] reads the payload of the
//! dialer's hello as the hello of the specification: the chain id, the genesis hash, the protocol
//! versions, the node id against the key the transport authenticated, and the validator claim
//! against the chain's registrations (a node key for a peer, a consensus key for a forger link).
//! It answers with its own hello as the payload of its reply. A hello that is refused is scored
//! ([`Offence::HandshakeRefused`]) and the session ends with the refusal's code: it answers the
//! hello with the code first when the specification has it answer (`super::session`).

use std::sync::Arc;
use std::time::Duration;

use heartwood_kernel::Clock;
use heartwood_p2p_wire::hello;

use super::ban_hammer::BanHammer;
use super::seams::SessionId;
use crate::handshake::{HelloIdentity, JudgeError, LinkKind, judge_hello};
use crate::node_id::NodeId;
use crate::node_services::{NodeServices, PeerSide};
use crate::scoring::{Offence, Source};

/// The largest first message of a connection that takes a hello: the header, a path and a socket
/// id of the longest sizes the frame allows, and the longest hello. The session holds the
/// reader to it until the hello is accepted.
pub const FIRST_MESSAGE: usize = 14 + 255 + 100 + hello::MAX_LEN;

/// What a session needs to judge the hello of its peer.
pub struct HelloGate {
    /// What this node says of itself.
    pub identity: Arc<HelloIdentity>,
    /// The node, whose chain the hello is judged against.
    pub node: Arc<dyn NodeServices>,
    /// Where a refusal is scored.
    pub bans: Arc<BanHammer>,
    /// Where the code of a refusal is noted on the caller's peer record.
    pub peers: Arc<dyn PeerSide>,
    /// The time of the score.
    pub clock: Arc<dyn Clock>,
    /// The session.
    pub session: SessionId,
    /// The peer's address, normalised.
    pub ip: std::net::IpAddr,
    /// The id of the key the peer's transport authenticated.
    pub peer: NodeId,
    /// A forger link or an ordinary peer.
    pub kind: LinkKind,
    /// How long after the upgrade the hello may take.
    pub within: Duration,
    /// Called once with the hello when it is accepted, before the answer goes out: the session
    /// takes the node id over from an older session of the same id only now, so that a connection whose
    /// hello is refused (or never comes) evicts nobody.
    pub accepted: Box<dyn Fn(&hello::Hello) + Send + Sync>,
}

impl HelloGate {
    /// Judge the hello in `payload`; this node's own hello when the peer's is accepted, or the
    /// refusal's code, after the refusal is scored.
    pub fn answer(&self, payload: &[u8]) -> Result<(Vec<u8>, hello::Hello), &'static str> {
        let chain = self.node.chain();
        let judged = judge_hello(&self.identity, &*chain, payload, self.peer, self.kind);
        match judged {
            Ok(accepted) => {
                let counted = match self.kind {
                    LinkKind::Peer => (self.identity).note(&*chain, self.peer, &accepted.remote),
                    LinkKind::ForgerLink => None,
                };
                accepted.warn_activation(format_args!("at {}", self.ip), counted);
                let own = self
                    .identity
                    .local(&*chain)
                    .and_then(|own| own.to_bytes().ok());
                let own = own.ok_or_else(|| self.no_chain())?;
                (self.accepted)(&accepted.remote);
                Ok((own, accepted.remote))
            }
            Err(JudgeError::NoChain) => Err(self.no_chain()),
            Err(JudgeError::Refused(refusal)) => {
                let code = refusal.code();
                if refusal == crate::handshake::HelloRefusal::IncompatibleProtocol {
                    // A peer that has crossed an activation this node does not know is refused
                    // here; what it states still counts toward that activation.
                    if let (LinkKind::Peer, Ok(remote)) = (self.kind, hello::decode(payload)) {
                        (self.identity).note(&*chain, self.peer, &remote);
                    }
                    let (tip, floor) = chain.network_tip();
                    let protocol = chain.milestones().protocol_at(tip);
                    let floors = floor.minimum_versions.as_deref().unwrap_or_default();
                    heartwood_kernel::warning!(
                        "Refused the hello of {}: {code} at height {tip}. Check for an upgrade to protocol {protocol} (software floors {floors:?})",
                        self.ip
                    );
                } else {
                    heartwood_kernel::debug!("Refused the hello of {}: {code}", self.ip);
                }
                Err(self.scored(code))
            }
        }
    }

    /// The hello did not come within [`HelloGate::within`]: the source is scored and the code is
    /// the reason the socket ends with.
    pub fn too_slow(&self) -> &'static str {
        heartwood_kernel::debug!("No hello from {} in time", self.ip);
        self.scored("hello_too_slow")
    }

    /// Score the source for a refused handshake with `code`; the close adds no ban of its own.
    fn scored(&self, code: &'static str) -> &'static str {
        self.bans.refused(self.session);
        let source = Source {
            ip: self.ip,
            node_id: Some(self.peer.0),
        };
        let now = self.clock.monotonic_ms();
        (self.bans).offend(&source, Offence::HandshakeRefused, code, now);
        if self.kind == LinkKind::Peer {
            self.peers.record_hello_refusal(self.ip, code);
        }
        code
    }

    /// This node cannot state a hello: nobody is at fault, so the socket ends unscored.
    fn no_chain(&self) -> &'static str {
        self.bans.refused(self.session);
        "no_hello"
    }
}
