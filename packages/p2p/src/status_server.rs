//! The served status: the header of the tip and the newest attestation per validator the node
//! holds (`docs/spec/wire.md`, `p2p.peer.getStatus`).
//!
//! The attestations are those of the node's [`AttestationStore`], the newest valid one per
//! validator, at most the seats of the round, the seated validators first. The store is the
//! attestation session's: the forger links post into it, and a node wired to verify its peers'
//! attestations gives the communicator the same one ([`AttestationLinks::with_store`]). Nothing
//! waits for a signature: a reply is the header and the attestations held when it is asked for.

use std::sync::Arc;

use heartwood_crypto::blocks::encode_header;
use heartwood_kernel::Clock;
use heartwood_p2p_wire::codecs::peer::{StatusReply, get_status_encode_response};
use tokio::sync::watch;

use crate::attestation::{AttestationStore, reply_limit};
use crate::attestation_links::AttestationLinks;
use crate::node_services::NodeServices;
use crate::server::seams::ServerRefusal;

/// The served status.
pub struct StatusServer {
    node: Arc<dyn NodeServices>,
    attestation: Arc<AttestationLinks>,
}

impl StatusServer {
    /// A status server over `node`, serving the attestations `attestation` holds. `clock` is the
    /// wall clock of the node.
    pub fn new(
        node: Arc<dyn NodeServices>,
        attestation: Arc<AttestationLinks>,
        clock: Arc<dyn Clock>,
    ) -> StatusServer {
        let _ = clock;
        StatusServer { node, attestation }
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

    /// The server's task: it ends with the shutdown.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                return;
            }
        }
    }
}
