//! The forger links' attestation requests: once a round, the relay asks each hosted validator's
//! link for an attestation (`p2p.internal.getAttestationRequest` and `postAttestation`), in place
//! of the earlier session and its challenge.
//!
//! A forger holds one link per consensus key, to each of its relays (`docs/spec/wire.md`, "The
//! forger link"). The session admits a link by the key it presented ([`Admission`]), attaches it
//! ([`Links`]), answers its long poll with the round to attest the first time the link's key is
//! active for a round, and keeps the attestations the links post in the store the status reply is
//! served from. A link whose key is neither active for the round nor pending for the next is
//! refused at its next request, and its long poll ends in that refusal at the round start, which
//! closes the socket.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_kernel::{Clock, debug, warning};
use heartwood_p2p_wire::attestation as object;
use heartwood_p2p_wire::hello::{Hello, version_at};
use heartwood_p2p_wire::internal::AttestationRequest;
use heartwood_primitives::Address;
use tokio::time::{Instant, sleep};

use crate::attestation::{AttestationStore, accept_posted};
use crate::node_id::NodeId;
use crate::node_services::{AttestedKeys, NodeServices};
use crate::server::forger_link::{Admission, Attached, Link, Links, Refusal};
use crate::server::seams::{ServerRefusal, ServerRequest, SessionEvents, SessionId};
use crate::view::OnlineSink;

/// How long a long poll holds before it answers that there is nothing to attest: shorter than the
/// forger's 15 s deadline for the route.
pub const POLL_HOLD: Duration = Duration::from_secs(10);

/// How often a held poll looks at the node's round.
const POLL_TICK: Duration = Duration::from_millis(500);

/// What a relay answers the round to a forger while it holds for an activation its software does
/// not know ([`crate::activation_record`]).
pub const HELD_FOR_ACTIVATION: &str = "upgrade_required: seated validators announce an activation at the next block that this relay's software does not know; upgrade the relay";

/// What a relay answers the round to a forger that states another protocol version than its own
/// for the next block: the wire's code for the difference, then the cause.
pub const VERSION_DIFFERS: &str = "incompatible_protocol: the forger's protocol version at the next block is not this relay's; restart the forger on the relay's release";

/// The online record of a relay that keeps none.
struct NoOnline;

impl OnlineSink for NoOnline {
    fn set_version(&self, _validator: Address, _round: u32, _version: String) {}
}

/// The relay's side of the forger links' attestations.
pub struct AttestationLinks {
    node: Arc<dyn NodeServices>,
    clock: Arc<dyn Clock>,
    admission: Admission,
    links: Links,
    store: AttestationStore,
    online: Arc<dyn OnlineSink>,
    hold: Duration,
}

impl AttestationLinks {
    /// A session over `node`'s registered validators, on `clock`, that does not know which
    /// validators its relay hosts (the registered ones are admitted) and keeps its attestations in an
    /// unkeyed store of its own; a node gives it its keyed store with
    /// [`AttestationLinks::with_store`].
    pub fn new(node: Arc<dyn NodeServices>, clock: Arc<dyn Clock>) -> AttestationLinks {
        AttestationLinks {
            node,
            clock,
            admission: Admission::new(),
            links: Links::default(),
            store: AttestationStore::new(),
            online: Arc::new(NoOnline),
            hold: POLL_HOLD,
        }
    }

    /// The same session admitting the links of `validators` only (the relay's configuration).
    pub fn hosting(self, validators: Vec<Address>) -> AttestationLinks {
        let admission = Admission::hosting(validators);
        AttestationLinks { admission, ..self }
    }

    /// The same session keeping its attestations in `store`, the one the node's client keeps its
    /// peers' in and the status reply is served from.
    pub fn with_store(self, store: AttestationStore) -> AttestationLinks {
        AttestationLinks { store, ..self }
    }

    /// The same session telling `online` of each attestation it keeps as the newest of its
    /// validator.
    pub fn with_online(self, online: Arc<dyn OnlineSink>) -> AttestationLinks {
        AttestationLinks { online, ..self }
    }

    /// The attestations the node holds.
    pub fn store(&self) -> &AttestationStore {
        &self.store
    }

    /// Whether a forger link is attached.
    pub fn is_attached(&self) -> bool {
        !self.links.is_empty()
    }

    /// The validators whose forgers are linked to this node, each once: the links whose key is
    /// active for the node's round now. A link is judged again here, so a link whose key lapsed
    /// and that has made no request since is not counted, and neither is one whose key is only
    /// pending for the next round (it signs nothing yet).
    pub fn on_this_node(&self) -> Vec<Address> {
        let chain = self.node.chain();
        let mut found: Vec<Address> = Vec::new();
        for link in self.links.attached() {
            let Ok(now) = self.admission.recheck(chain.as_ref(), &link) else {
                continue;
            };
            if now.active && !found.contains(&now.validator) {
                found.push(now.validator);
            }
        }
        found
    }

    /// The link of the request's socket, admitted and attached, without counting the request.
    /// A link that is refused is logged once, with the reason.
    fn link(&self, request: &ServerRequest) -> Result<Link, ServerRefusal> {
        let refused = |why: Refusal| {
            self.log_refused(request.ip, self.admission.reason(why));
            ServerRefusal::new(403, why.text())
        };
        let Some(id) = request.node_id.map(NodeId) else {
            self.log_refused(request.ip, "the connection proved no key");
            return Err(ServerRefusal::new(403, Refusal::UnknownKey.text()));
        };
        let chain = self.node.chain();
        let held = self.links.link_of(id, request.session);
        let link = match held {
            Some(held) => self.admission.recheck(chain.as_ref(), &held),
            None => {
                let seated = || self.node.active_validators_next_round().unwrap_or_default();
                self.admission
                    .admit(chain.as_ref(), seated, id, request.from_forger)
            }
        }
        .map_err(refused)?;
        match self.links.attach(&link, request.session, request.ip) {
            Attached::Replaced(older) => {
                let hrp = chain.network().hrp;
                let (validator, ip) = (link.validator.to_text(hrp), request.ip);
                warning!(
                    "A new forger link from {ip} for {validator} replaces the link from {older}"
                );
            }
            Attached::New => debug!("A forger link was admitted from {}", request.ip),
            Attached::Superseded => {
                self.log_refused(request.ip, "a newer link of this key holds the link");
                return Err(ServerRefusal::new(
                    403,
                    "A newer link of this key holds the link",
                ));
            }
            Attached::Known => {}
        }
        Ok(link)
    }

    /// The one line a refused link of `ip` writes.
    fn log_refused(&self, ip: IpAddr, reason: &str) {
        warning!("A forger link from {ip} was refused: {reason}");
    }

    /// Admit the request's link and count the request against it: at most `rate_limit` a second
    /// per link, 429 beyond.
    pub fn admit(&self, request: &ServerRequest, rate_limit: u32) -> Result<Link, ServerRefusal> {
        let link = self.link(request)?;
        match self.links.count(
            link.node_id,
            request.session,
            rate_limit,
            self.clock.now_ms(),
        ) {
            true => Ok(link),
            false => Err(ServerRefusal::new(429, "Rate limit exceeded")),
        }
    }

    /// Whether the round for the block after `tip` may be served on `request`'s socket: the
    /// protocol version its peer states for that block is this node's own, from the two fields of
    /// its hello ([`version_at`], as a peer's announced activation is read). `tip` is the tip of
    /// the round about to be served, so that the block judged is the block the forger would sign.
    /// Otherwise the refusal names the reason; the socket stays.
    pub fn serves_round(&self, request: &ServerRequest, tip: u32) -> Result<(), ServerRefusal> {
        if self.node.holds_after(tip) {
            return Err(ServerRefusal::new(499, HELD_FOR_ACTIVATION));
        }
        let (version, next) = crate::handshake::announced(self.node.chain().as_ref(), tip);
        let height = tip.saturating_add(1);
        match (self.links).states(request.session, height, version_at(version, next, height)) {
            true => Ok(()),
            false => Err(ServerRefusal::new(499, VERSION_DIFFERS)),
        }
    }

    /// The long poll of `link`: the round to attest the first time the link's key is active for a
    /// round, or nothing once the hold is over. A poll that waits for a round re-judges the link
    /// at every tick, so a key replaced at a round start ends it in a refusal.
    pub async fn poll(
        &self,
        mut link: Link,
        request: &ServerRequest,
    ) -> Result<AttestationRequest, ServerRefusal> {
        let end = Instant::now()
            .checked_add(self.hold)
            .unwrap_or_else(Instant::now);
        loop {
            if link.active && self.links.ask(link.node_id, request.session, link.round) {
                return Ok(AttestationRequest::Round(link.round));
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(AttestationRequest::Idle);
            }
            sleep(left.min(POLL_TICK)).await;
            if !self.links.holds(link.node_id, request.session) {
                return Ok(AttestationRequest::Idle);
            }
            link = self.link(request)?;
        }
    }

    /// The attestation `bytes` that `link` posted: kept when it verifies, and recorded online when
    /// it is the newest of its validator. A link whose key is still pending posts nothing (499). A malformed object is `bad_attestation` and closes the
    /// socket; an object of another validator than the link's, or one the node cannot count, is
    /// answered 499 and the socket kept.
    pub fn post(&self, link: &Link, bytes: &[u8]) -> Result<(), ServerRefusal> {
        if !link.active {
            let pending = "The link's key is pending: it signs from the round it becomes active";
            return Err(ServerRefusal::new(499, pending));
        }
        let attestation =
            object::decode(bytes).map_err(|_| ServerRefusal::new(400, "bad_attestation"))?;
        if attestation.body.validator != *link.validator.as_bytes() {
            let other = "The attestation names another validator than the link's";
            return Err(ServerRefusal::new(499, other));
        }
        let chain = self.node.chain();
        accept_posted(chain.as_ref(), &self.store, self.online.as_ref(), bytes)
            .map(|_| ())
            .map_err(|ignored| match ignored {
                crate::attestation::Ignored::Malformed => {
                    ServerRefusal::new(400, "bad_attestation")
                }
                other => {
                    ServerRefusal::new(499, format!("The attestation does not count: {other:?}"))
                }
            })
    }
}

impl SessionEvents for AttestationLinks {
    fn opened(&self, session: SessionId, _ip: IpAddr) {
        self.links.opened(session);
    }

    fn closed(&self, session: SessionId, _ip: IpAddr) {
        self.links.closed(session);
    }

    fn helloed(&self, session: SessionId, hello: &Hello) {
        self.links.helloed(session, hello);
    }
}

impl AttestedKeys for AttestationLinks {
    fn attested(&self) -> Vec<Address> {
        self.on_this_node()
    }
}
