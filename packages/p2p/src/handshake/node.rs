//! The hello as a node runs it over the chain it holds: its own hello, the checks of a peer's
//! hello over that chain's registrations, and the hello of a node that dials
//! (`docs/spec/wire.md`, "The hello" and "Validator check").
//!
//! Every function here judges values; the bytes' format is the codec's
//! (`heartwood_p2p_wire::hello`) and the order of the refusals is [`super::check_hello`]'s.

use std::sync::{Arc, Mutex, PoisonError};

use heartwood_p2p_wire::hello::Hello;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::AnyPublicKey;

use super::{
    Accepted, HelloExchange, HelloRefusal, HelloSource, LinkKind, LocalHello, RegisteredKeys,
    accept_hello, check_validator_by_id,
};
use crate::activation_record::{ActivationRecord, Announced};
use crate::attestation::{node_round, rounds_ahead};
use crate::node_id::NodeId;
use crate::tls::PeerKeys;
use crate::utils::is_valid_version::is_valid_version;
use crate::view::ChainView;

/// What a node says of itself in its hello, apart from the chain: the chain's side of it
/// (chain id, genesis hash, protocol versions) is read from the node's chain each time, because
/// the tip moves.
#[derive(Debug, Clone)]
pub struct HelloIdentity {
    /// The node's own id: the id of its transport key.
    pub node_id: NodeId,
    /// The validator the node claims, if any. A relay that hosts validators, a sentry and a
    /// forger's link each decide it themselves; an ordinary node names none.
    pub validator: Option<Address>,
    /// The listening peer-to-peer port; 0 offers no service.
    pub p2p_port: u16,
    /// The node API port; 0 offers no service.
    pub api_port: u16,
    /// The indexer port; 0 offers no service.
    pub indexer_port: u16,
    /// The software version, 1 to 32 printable ASCII bytes.
    pub version: String,
    /// Where the protocol a peer's hello states is noted, so that the activations seated
    /// validators announce are counted; none notes nothing.
    pub activations: Option<Arc<ActivationRecord>>,
}

impl HelloIdentity {
    /// The identity of an ordinary node: no validator, the one port it listens on, no API or
    /// indexer port.
    pub fn new(node_id: NodeId, p2p_port: u16, version: &str) -> HelloIdentity {
        HelloIdentity {
            node_id,
            validator: None,
            p2p_port,
            api_port: 0,
            indexer_port: 0,
            version: version.to_owned(),
            activations: None,
        }
    }

    /// Note the hello `remote` of the peer whose transport authenticated `authenticated` in the
    /// record of announced activations, and the count of the activation it announces, if it
    /// announces one this node does not know.
    pub fn note(
        &self,
        chain: &dyn ChainView,
        authenticated: NodeId,
        remote: &Hello,
    ) -> Option<Announced> {
        let record = self.activations.as_ref()?;
        record.note_on(chain, authenticated, remote);
        record.of_activation(chain, remote.next?)
    }

    /// The hello of this node over `chain`: the chain id and genesis hash the node's chain
    /// states, the protocol version of the latest milestone entry at or below the tip that sets
    /// one (1 when none does), and the first entry above the tip that sets one as the announced
    /// activation. `None` while the node does not know its genesis hash yet, or when a field of
    /// the identity is outside the layout (a version that is not 1 to 32 printable ASCII bytes).
    pub fn local(&self, chain: &dyn ChainView) -> Option<LocalHello> {
        let identity = chain.chain_identity()?;
        let (protocol_version, next) = announced(chain, chain.network_tip().0);
        let local = LocalHello {
            hello: Hello {
                chain_id: identity.chain_id,
                genesis_hash: identity.genesis_hash,
                protocol_version,
                next,
                node_id: self.node_id.0,
                validator: self.validator.map(|validator| *validator.as_bytes()),
                p2p_port: self.p2p_port,
                api_port: self.api_port,
                indexer_port: self.indexer_port,
                version: self.version.clone(),
            },
        };
        local.to_bytes().ok().map(|_| local)
    }
}

/// The protocol version of the latest milestone entry at or below `tip` that sets one (1 when none
/// does) and the first entry above it that sets one: what a hello of a node whose tip is at `tip`
/// states of the protocol, from the entries as the file states them, by their own heights.
pub fn announced(chain: &dyn ChainView, tip: u32) -> (u16, Option<(u32, u16)>) {
    super::announced_on(chain.milestones(), tip)
}

/// Recheck an open session even when a peer already spoke the new protocol
/// before this node crossed the boundary. An ordinary peer whose hello states what this node's
/// milestones state at some tip, or the version of this node's own next step, is compatible here
/// as at the hello ([`super::compatible_on`]); a forger link keeps the hello-only rule (it has its
/// own next-block rule).
pub(crate) fn current(chain: &dyn ChainView, remote: &Hello, kind: LinkKind) -> bool {
    let (tip, floor) = chain.network_tip();
    let (protocol, next) = announced(chain, tip);
    let milestones = chain.milestones();
    (super::compatible_with(protocol, next, remote)
        || kind == LinkKind::Peer
            && (super::states_at_some_tip(milestones, remote.protocol_version, remote.next)
                || super::at_own_next_step(next, remote)))
        && (milestones.protocol_upgrade(tip).is_none()
            || is_valid_version(Some(&remote.version), floor, &[], &chain.network().name))
}

/// The registrations of `chain`, as the validator check reads them: the node keys a validator
/// registered, and for a forger link its consensus keys active for the node's round or pending
/// for the next.
#[derive(Clone, Copy)]
pub struct ChainKeys<'a>(pub &'a dyn ChainView);

impl RegisteredKeys for ChainKeys<'_> {
    fn node_keys(&self, validator: &Address) -> Vec<AnyPublicKey> {
        self.0.node_keys_of(validator)
    }

    fn link_keys(&self, validator: &Address) -> Vec<AnyPublicKey> {
        let Ok(round) = u32::try_from(node_round(self.0)) else {
            return Vec::new();
        };
        (rounds_ahead(self.0, round).into_iter())
            .filter_map(|at| self.0.consensus_key_for_round(validator, at))
            .collect()
    }
}

/// Judge the hello in `bytes` that arrived over the connection of the node `authenticated`, of
/// `kind`: the hello (chain id, genesis hash, protocol, node id), then the validator claim over
/// `chain`'s registrations. The refusal is the specification's code.
pub fn judge_hello(
    identity: &HelloIdentity,
    chain: &dyn ChainView,
    bytes: &[u8],
    authenticated: NodeId,
    kind: LinkKind,
) -> Result<Accepted, JudgeError> {
    let local = identity.local(chain).ok_or(JudgeError::NoChain)?;
    let schedule = (kind == LinkKind::Peer).then(|| chain.milestones());
    let accepted =
        accept_hello(schedule, &local, bytes, authenticated).map_err(JudgeError::Refused)?;
    if !current(chain, &accepted.remote, kind) {
        return Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol));
    }
    check_validator_by_id(&accepted, kind, authenticated, &ChainKeys(chain))
        .map_err(JudgeError::Refused)?;
    Ok(accepted)
}

/// Why a hello was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgeError {
    /// The hello or the validator claim is refused: the peer is at fault.
    Refused(HelloRefusal),
    /// This node cannot state its own hello (no genesis hash yet): nobody is at fault.
    NoChain,
}

/// The hello source of a node that dials over TLS: its hello is `identity` over `chain` at the
/// time of the dial, and the accepting side must be the node whose key the dial's handshake
/// verified, which `keys` recorded for the address as dialled ([`PeerKeys::dialed`]: only dials
/// write it, so a connection from the same address cannot stand for it). A dial whose handshake
/// left no verified key is refused as `node_id_mismatch`. A node that cannot state a hello yet (no genesis
/// hash) dials without one.
pub fn dialer_hellos(
    identity: HelloIdentity,
    chain: Arc<dyn ChainView>,
    keys: Arc<PeerKeys>,
) -> HelloSource {
    Arc::new(move |address| {
        let local = identity.local(&*chain)?;
        let keys = Arc::clone(&keys);
        let ip = address.ip();
        let expected = move || keys.dialed(ip);
        let held = Arc::new(Mutex::new(None));
        let record = Arc::clone(&held);
        let view = Arc::clone(&chain);
        let (noted, by) = (Arc::clone(&chain), identity.clone());
        let note =
            move |authenticated: NodeId, remote: &Hello| by.note(&*noted, authenticated, remote);
        let schedule = Some(chain.milestones().clone());
        let gate = move |remote: &Hello| {
            if !current(&*view, remote, LinkKind::Peer) {
                return Err(HelloRefusal::IncompatibleProtocol);
            }
            *record.lock().unwrap_or_else(PoisonError::into_inner) = Some(remote.clone());
            Ok(())
        };
        let mut exchange =
            HelloExchange::checked(local, schedule, Arc::new(expected), note, gate).ok()?;
        let view = Arc::clone(&chain);
        exchange.current = Arc::new(move || {
            held.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_none_or(|remote| current(&*view, remote, LinkKind::Peer))
        });
        Some(exchange)
    })
}
