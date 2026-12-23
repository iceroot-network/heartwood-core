//! The served status: the header of the tip and the newest attestation per validator the node
//! holds (`docs/spec/wire.md`, `p2p.peer.getStatus`).
//!
//! The attestations are those of the node's [`AttestationStore`], the newest valid one per
//! validator, at most the seats of the round, the seated validators first. The store is the
//! attestation session's: the forger links post into it, and a node wired to verify its peers'
//! attestations gives the communicator the same one ([`AttestationLinks::with_store`]). Nothing
//! waits for a signature: a reply is the header and the attestations held when it is asked for.
//!
//! The status reply is the only way an attestation leaves the node, and only the nodes that hold
//! this relay as a peer ask for it. So a relay whose forger links are attached and that holds
//! peers of its own, but that no peer has asked for its status for [`UNASKED_FOR_MS`], warns that its
//! validators' attestations reach no other node; the warning repeats at most every
//! [`WARN_EVERY_MS`] while it lasts, and the next peer's request is logged once
//! (`docs/operating.md`, section 15).

use std::sync::{Arc, Mutex, PoisonError};

use heartwood_crypto::blocks::encode_header;
use heartwood_kernel::{Clock, info, warning};
use heartwood_p2p_wire::codecs::peer::{StatusReply, get_status_encode_response};
use tokio::sync::watch;

use crate::attestation::{AttestationStore, reply_limit};
use crate::attestation_links::AttestationLinks;
use crate::node_services::{NodeServices, PeerSide};
use crate::server::seams::ServerRefusal;

/// How long no peer may go without asking for the status, while forger links are attached,
/// before the relay warns, in milliseconds: two of the monitor's 600 s network-status cadences, at
/// each of which a node pings every peer it holds.
pub const UNASKED_FOR_MS: i64 = 20 * 60_000;

/// The least time between two warnings of the same silence, in milliseconds.
pub const WARN_EVERY_MS: i64 = 60 * 60_000;

/// How often the server's task looks.
pub const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The served status.
pub struct StatusServer {
    node: Arc<dyn NodeServices>,
    attestation: Arc<AttestationLinks>,
    clock: Arc<dyn Clock>,
    peers: Option<Arc<dyn PeerSide>>,
    /// When a peer last asked for the status, and when the silence was last warned of, both
    /// monotonic readings ([`Clock::monotonic_ms`]), so that a step of the wall clock neither
    /// brings the warning nor hides it.
    reach: Mutex<(i64, Option<i64>)>,
}

impl StatusServer {
    /// A status server over `node`, serving the attestations `attestation` holds. `clock` is the
    /// clock of the node; the server reads its monotonic reading.
    pub fn new(
        node: Arc<dyn NodeServices>,
        attestation: Arc<AttestationLinks>,
        clock: Arc<dyn Clock>,
    ) -> StatusServer {
        StatusServer {
            node,
            attestation,
            reach: Mutex::new((clock.monotonic_ms(), None)),
            clock,
            peers: None,
        }
    }

    /// The same server reading the peers the node holds from `peers`; without them it holds none
    /// and never warns of the silence.
    pub fn with_peers(self, peers: Arc<dyn PeerSide>) -> StatusServer {
        let peers = Some(peers);
        StatusServer { peers, ..self }
    }

    /// A peer (not a forger link) asked for the status now.
    pub fn asked_by_peer(&self) {
        let mut reach = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
        let warned = std::mem::replace(&mut *reach, (self.clock.monotonic_ms(), None)).1;
        if warned.is_some() {
            info!("A peer asked this relay for its status again: attestations leave it again");
        }
    }

    /// Warn when forger links are attached, the node holds peers, and no peer has asked for the
    /// status for [`UNASKED_FOR_MS`]; at most once every [`WARN_EVERY_MS`].
    pub fn look(&self) {
        let now = self.clock.monotonic_ms();
        let held = self.peers.as_ref().is_some_and(|p| !p.peers().is_empty());
        let linked = self.attestation.on_this_node().len();
        let mut reach = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
        let (asked, warned) = *reach;
        let again = warned.is_none_or(|at| now.saturating_sub(at) >= WARN_EVERY_MS);
        if !held || linked == 0 || now.saturating_sub(asked) < UNASKED_FOR_MS || !again {
            return;
        }
        reach.1 = Some(now);
        let minutes = now.saturating_sub(asked) / 60_000;
        warning!(
            "No peer has asked this relay for its status for {minutes} minutes, so the attestations of its {linked} linked validators reach no other node: other relays count them offline and refuse their revokes as validator_offline. Make the relay's P2P port reachable so that other nodes hold it as a peer, or list a reachable relay first in the forgers' relays, which also moves their block calls to it (docs/operating.md, section 15)"
        );
    }

    /// The attestations the node holds.
    pub fn store(&self) -> &AttestationStore {
        self.attestation.store()
    }

    /// The reply to getStatus: the tip header and the attestations the node holds.
    pub async fn get_status(&self) -> Result<Vec<u8>, ServerRefusal> {
        let chain = self.node.chain();
        let tip = chain.last_block();
        // The validators seated now and those the round after the tip seats come first.
        let mut seated = chain.active_validators();
        seated.extend(self.node.active_validators_next_round().unwrap_or_default());
        let header = encode_header(&tip.header)
            .map_err(|_| ServerRefusal::new(500, "An internal server error occurred"))?;
        Ok(get_status_encode_response(&StatusReply {
            header,
            attestations: self.store().objects(
                chain.as_ref(),
                &seated,
                reply_limit(chain.as_ref()),
            ),
        }))
    }

    /// Look at the tip now. Nothing is cached, so there is nothing to refresh.
    pub fn refresh(&self) {}

    /// The server's task: it looks every [`LOOK_EVERY`] and ends with the shutdown.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            tokio::select! {
                changed = shutdown.changed() => if changed.is_err() { return },
                () = tokio::time::sleep(LOOK_EVERY) => self.look(),
            }
        }
    }
}
