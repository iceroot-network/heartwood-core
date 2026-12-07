//! The hello exchange after the TLS handshake: the chain and protocol checks, the node id of the
//! hello against the key the transport authenticated, and the validator claim
//! (`docs/spec/wire.md`, "The hello" and "Validator check").
//!
//! The refusal codes are the specification's. Whether a peer is a forger link or an ordinary peer
//! decides which key a claimed validator must present.
//!
//! The order of the checks is the order of the specification's table of refusal codes: the chain
//! id, the genesis hash, the protocol versions, the node id; the validator claim is judged last,
//! by [`check_validator_by_id`], because it needs the chain's registrations. A hello that does not parse
//! is `bad_hello` before any of them. The module judges values; the bytes' format is the codec's
//! (`heartwood_p2p_wire::hello`).

use heartwood_p2p_wire::hello::{self, Hello};
use heartwood_p2p_wire::nes::{Heartbeat, Message};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::AnyPublicKey;
use thiserror::Error;

use crate::node_id::NodeId;

mod exchange;
#[cfg(feature = "node")]
mod node;

pub use exchange::{HelloExchange, HelloSource};
#[cfg(feature = "node")]
pub use node::{ChainKeys, HelloIdentity, JudgeError, announced, dialer_hellos, judge_hello};

/// Why a hello is refused: the codes of the wire specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HelloRefusal {
    /// The hello does not parse.
    #[error("bad_hello")]
    BadHello,
    /// The chain id differs.
    #[error("chain_id_mismatch")]
    ChainId,
    /// The genesis hash differs.
    #[error("genesis_mismatch")]
    Genesis,
    /// The protocol versions are neither equal nor related by an announced activation.
    #[error("incompatible_protocol")]
    IncompatibleProtocol,
    /// The hello's node id is not the id of the key the transport authenticated.
    #[error("node_id_mismatch")]
    NodeId,
    /// The claimed validator's registered key is not the presented one.
    #[error("validator_key_mismatch")]
    ValidatorKey,
}

impl HelloRefusal {
    /// The code of the specification for the refusal.
    pub const fn code(self) -> &'static str {
        match self {
            HelloRefusal::BadHello => "bad_hello",
            HelloRefusal::ChainId => "chain_id_mismatch",
            HelloRefusal::Genesis => "genesis_mismatch",
            HelloRefusal::IncompatibleProtocol => "incompatible_protocol",
            HelloRefusal::NodeId => "node_id_mismatch",
            HelloRefusal::ValidatorKey => "validator_key_mismatch",
        }
    }

    /// The refusal a code of the specification names; none for any other text.
    pub fn from_code(code: &str) -> Option<HelloRefusal> {
        const ALL: [HelloRefusal; 6] = [
            HelloRefusal::BadHello,
            HelloRefusal::ChainId,
            HelloRefusal::Genesis,
            HelloRefusal::IncompatibleProtocol,
            HelloRefusal::NodeId,
            HelloRefusal::ValidatorKey,
        ];
        ALL.into_iter().find(|refusal| refusal.code() == code)
    }

    /// Whether the accepting side answers a hello it refuses with this code: every code but
    /// `bad_hello`, since a hello that does not parse leaves nothing to answer.
    pub const fn answered(self) -> bool {
        !matches!(self, HelloRefusal::BadHello)
    }
}

/// The status of the accepting side's answer to a hello it refuses: the code is the payload
/// (`docs/spec/wire.md`, "Refusal codes of this file").
pub const HELLO_REFUSED_STATUS: u16 = 403;

/// The answer to the dialer's hello `id` that carries `refusal`: an error status and the code as
/// the whole payload, no other text. None for a refusal that is not answered.
pub fn refusal_answer(id: u32, refusal: HelloRefusal) -> Option<Message> {
    refusal.answered().then(|| Message {
        status_code: HELLO_REFUSED_STATUS,
        payload: refusal.code().as_bytes().to_vec(),
        ..Message::server_hello(id, Heartbeat::default(), String::new())
    })
}

/// The refusal an error reply says, from its status and payload; none when the status is another
/// or the payload is not the code of an answered refusal, which is then a plain failure.
pub fn refusal_of_reply(status: u16, payload: &str) -> Option<HelloRefusal> {
    if status != HELLO_REFUSED_STATUS {
        return None;
    }
    HelloRefusal::from_code(payload).filter(|refusal| refusal.answered())
}

/// What this node states of itself, against which a peer's hello is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHello {
    /// The hello this node sends.
    pub hello: Hello,
}

impl LocalHello {
    /// The bytes this node sends as its hello; [`HelloRefusal::BadHello`] when a field of it is
    /// outside the limits of the layout (a node never sends a hello it would refuse itself).
    pub fn to_bytes(&self) -> Result<Vec<u8>, HelloRefusal> {
        hello::encode(&self.hello).map_err(|_| HelloRefusal::BadHello)
    }
}

/// What a peer's accepted hello gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The peer's node id (the id of its authenticated key).
    pub node_id: NodeId,
    /// The validator the peer claims, if any; [`check_validator_by_id`] judges the claim.
    pub validator: Option<Address>,
    /// The activation the peer announces that this node does not know: a warning, never a refusal.
    pub unknown_activation: bool,
    /// The hello as the peer sent it: its ports and software version are for the peer record.
    pub remote: Hello,
}

/// Whether two nodes whose hellos state these protocol versions and announced activations can talk:
/// the versions are equal, or exactly one side announces an activation whose version equals the
/// other side's protocol version (the announcing side is about to pass what the other has
/// passed). Two sides that both announce one, with versions that differ, are not compatible.
pub fn compatible(local: &Hello, remote: &Hello) -> bool {
    if local.protocol_version == remote.protocol_version {
        return true;
    }
    match (local.next, remote.next) {
        (Some((_, version)), None) => version == remote.protocol_version,
        (None, Some((_, version))) => version == local.protocol_version,
        _ => false,
    }
}

/// Whether the activation `remote` announces is one this node does not know: it announces one, it
/// is not the one this node announces itself, and its version is above this node's own protocol
/// version (a version this node has passed is known to it).
fn unknown_activation(local: &Hello, remote: &Hello) -> bool {
    match remote.next {
        Some(next) => local.next != Some(next) && next.1 > local.protocol_version,
        None => false,
    }
}

/// Check `remote`, the hello of the peer whose authenticated key has the id `authenticated`, against
/// `local`: chain id, genesis hash, protocol compatibility, node id. The validator claim is checked
/// by the caller with [`check_validator_by_id`].
pub fn check_hello(
    local: &LocalHello,
    remote: &Hello,
    authenticated: NodeId,
) -> Result<Accepted, HelloRefusal> {
    if remote.chain_id != local.hello.chain_id {
        return Err(HelloRefusal::ChainId);
    }
    if remote.genesis_hash != local.hello.genesis_hash {
        return Err(HelloRefusal::Genesis);
    }
    if !compatible(&local.hello, remote) {
        return Err(HelloRefusal::IncompatibleProtocol);
    }
    if NodeId(remote.node_id) != authenticated {
        return Err(HelloRefusal::NodeId);
    }
    Ok(Accepted {
        node_id: authenticated,
        validator: remote.validator.map(Address::from_bytes),
        unknown_activation: unknown_activation(&local.hello, remote),
        remote: remote.clone(),
    })
}

/// Read the hello in `bytes` and check it as [`check_hello`] does: the one entry the session calls
/// with the first frame's payload.
pub fn accept_hello(
    local: &LocalHello,
    bytes: &[u8],
    authenticated: NodeId,
) -> Result<Accepted, HelloRefusal> {
    let remote = hello::decode(bytes).map_err(|_| HelloRefusal::BadHello)?;
    check_hello(local, &remote, authenticated)
}

/// The kind of connection a hello arrived on, which decides the key a claimed validator must have
/// presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// An ordinary peer: its node key must be one the validator registered (role 3).
    Peer,
    /// A forger link: its TLS client key must be the consensus key (role 2) of the validator that
    /// is active for the round or pending for the next.
    ForgerLink,
}

/// What the validator check reads of the chain's registrations. The node implements it over its
/// state: the node keys are `ChainView::node_keys_of`; the keys in force for a link are the
/// consensus key active for the round and the one pending for the next, which the state alone
/// knows.
pub trait RegisteredKeys {
    /// The node keys (role 3) `validator` has registered.
    fn node_keys(&self, validator: &Address) -> Vec<AnyPublicKey>;

    /// The consensus keys (role 2) of `validator` that are active for the round or pending for the
    /// next.
    fn link_keys(&self, validator: &Address) -> Vec<AnyPublicKey>;
}

/// Judge the validator claim of an accepted hello: a hello that names no validator passes; one that
/// names a validator must have been sent over a connection whose key is registered by that
/// validator for the kind of link (`validator_key_mismatch` otherwise, also for a validator the
/// chain does not know, which has no key to match). A relay hosts several validators that share its
/// one node key, so the check is a set lookup and passes for whichever hosted validator the hello
/// names. The id is that of the key the connection's transport kept: a registered key is the
/// presented one when its id is `presented`.
pub fn check_validator_by_id(
    accepted: &Accepted,
    kind: LinkKind,
    presented: NodeId,
    registered: &dyn RegisteredKeys,
) -> Result<(), HelloRefusal> {
    let Some(validator) = accepted.validator else {
        return Ok(());
    };
    let keys = match kind {
        LinkKind::Peer => registered.node_keys(&validator),
        LinkKind::ForgerLink => registered.link_keys(&validator),
    };
    match keys.iter().any(|key| NodeId::of(key) == presented) {
        true => Ok(()),
        false => Err(HelloRefusal::ValidatorKey),
    }
}

#[cfg(test)]
mod tests;
