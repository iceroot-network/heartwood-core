//! The route handlers, as the reference's controllers answer the peer routes and the forger's
//! internal routes: [`peer`] (getPeers, getCommonBlocks, getStatus), [`blocks`] (getBlocks,
//! postBlock), [`transactions`] (getUnconfirmedTransactions, postTransactions) and [`internal`]
//! (the forger's routes, the attestation routes among them). Each decodes its request with the
//! route's codec and encodes its answer with it.

pub mod blocks;
pub mod internal;
pub mod peer;
pub mod transactions;

use std::net::IpAddr;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use heartwood_kernel::{Clock, warning};
use heartwood_p2p_wire::RouteId;

use super::ServerOptions;
use super::seams::{RouteHandlers, ServerRefusal, ServerRequest};
use crate::attestation_links::AttestationLinks;
use crate::conflict::{ConflictSanctions, Serve};
use crate::hidden::HiddenPeers;
use crate::node_services::{NodeServices, PeerSide};
use crate::options::P2pOptions;
use crate::scoring::Scoring;
use crate::status_server::StatusServer;

/// What the controllers read and call.
pub struct ControllerParts {
    /// The node.
    pub node: Arc<dyn NodeServices>,
    /// The peer side.
    pub peers: Arc<dyn PeerSide>,
    /// The forger's attestation links.
    pub attestation: Arc<AttestationLinks>,
    /// The served status.
    pub status: Arc<StatusServer>,
    /// The clock: its monotonic reading times scores and bans, its wall time slots and rounds.
    pub clock: Arc<dyn Clock>,
    /// The p2p options: the node's port, `minimumValidatorReach`.
    pub options: Arc<P2pOptions>,
    /// The scores of the sources whose posted transactions fail.
    pub scoring: Arc<Scoring>,
    /// The peers getPeers never names.
    pub hidden: Arc<HiddenPeers>,
}

/// The controllers, as the server's route handlers.
pub struct Controllers {
    parts: ControllerParts,
    conflicts: Option<Arc<ConflictSanctions>>,
}

impl Controllers {
    /// The controllers of `parts`, with a warning for each `remoteAccess` entry that admits no
    /// forger ([`remote_access_warnings`]).
    pub fn new(parts: ControllerParts) -> Controllers {
        for text in remote_access_warnings(&parts.options) {
            warning!("{text}");
        }
        Controllers {
            parts,
            conflicts: None,
        }
    }

    /// These controllers, answering a peer whose chain conflicts with local finality only as
    /// `conflicts` says: its fetch in its minute, and any other request with 499 "App is not
    /// ready" (the socket kept, nothing scored).
    #[must_use]
    pub fn with_conflicts(mut self, conflicts: Arc<ConflictSanctions>) -> Controllers {
        self.conflicts = Some(conflicts);
        self
    }
}

/// The warnings the `remoteAccess` option gives at start: an entry with a prefix length matches no
/// source (the reference matches the source's text against it, which never holds a `/`), and a
/// list with no address admits no forger to the internal routes.
pub fn remote_access_warnings(options: &P2pOptions) -> Vec<String> {
    let entries = options.remote_access.iter();
    let mut warnings: Vec<String> = (entries.filter(|entry| entry.parse::<IpAddr>().is_err()))
        .map(|entry| {
            format!("The remoteAccess entry {entry} matches no address: it admits no forger")
        })
        .collect();
    if ServerOptions::from_p2p(options).remote_access.is_empty() {
        let none =
            "remoteAccess admits no address: no forger can reach this relay's internal routes";
        warnings.push(none.to_owned());
    }
    warnings
}

/// The message of the 400 for a request body the route refuses, and the reason of the ban it
/// brings.
pub const VALIDATION_FAILED: &str = "Validation failed";

/// A request body the route's reader refuses: 400 "Validation failed", as the validation plugin
/// answers a body its schema refuses.
fn invalid<E>(_: E) -> ServerRefusal {
    ServerRefusal::new(400, VALIDATION_FAILED)
}

/// A handler that failed: the 500 answer the reference's server gives an error that is not its
/// own (ended with the socket, never a ban).
fn internal<E>(_: E) -> ServerRefusal {
    ServerRefusal::new(500, "An internal server error occurred")
}

impl RouteHandlers for Controllers {
    fn handle(
        &self,
        route: RouteId,
        request: ServerRequest,
    ) -> BoxFuture<'_, Result<Vec<u8>, ServerRefusal>> {
        Box::pin(async move {
            let (p, r) = (&self.parts, &request);
            let caller = (r.node_id, r.ip);
            let serve = (self.conflicts.as_ref()).map(|c| c.serve(caller, r.from_forger, route));
            if serve == Some(Serve::NotAnswered) {
                return Err(ServerRefusal::not_ready());
            }
            match route {
                RouteId::GetPeers => peer::get_peers(p, r).await,
                RouteId::GetCommonBlocks => peer::get_common_blocks(p, r).await,
                RouteId::GetStatus => peer::get_status(p, r).await,
                RouteId::GetBlocks => blocks::get_blocks(p, r).await,
                RouteId::PostBlock => blocks::post_block(p, r).await,
                RouteId::GetUnconfirmedTransactions => transactions::get_unconfirmed(p, r).await,
                RouteId::PostTransactions => transactions::post_transactions(p, r).await,
                RouteId::EmitEvent => internal::emit_event(p, r).await,
                RouteId::GetCurrentRound => internal::get_current_round(p, r).await,
                RouteId::GetSlotNumber => internal::get_slot_number(p, r).await,
                RouteId::GetNetworkState => internal::get_network_state(p, r).await,
                RouteId::SyncBlockchain => internal::sync_blockchain(p, r).await,
                RouteId::GetAttestationRequest => internal::get_attestation_request(p, r).await,
                RouteId::PostAttestation => internal::post_attestation(p, r).await,
                RouteId::GetOwnLatest => internal::get_own_latest(p, r).await,
                RouteId::GetFinalityView => internal::get_finality_view(p, r).await,
            }
        })
    }
}
