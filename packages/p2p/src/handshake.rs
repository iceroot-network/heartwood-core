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

use heartwood_crypto::Milestones;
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
pub(crate) use node::current;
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
    /// The protocol versions are neither equal, nor related by an announced activation, nor a
    /// state this node's own milestones give at some tip, nor (for an ordinary peer) the version
    /// of this node's own next step.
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

impl Accepted {
    /// Log the activation the peer announces when this node does not know it, with the seated
    /// validators that announce it when they are counted.
    pub(crate) fn warn_activation(
        &self,
        peer: impl std::fmt::Display,
        counted: Option<exchange::Announced>,
    ) {
        if let (true, Some((height, version))) = (self.unknown_activation, self.remote.next) {
            let seats = seats_text(counted);
            heartwood_kernel::error!(
                "The peer {peer} announces an activation at height {height} to protocol version {version} that this node does not know{seats}. Run `heartwood update --check` now and upgrade before height {height} if confirmed by the release announcement."
            );
        }
    }
}

/// The count of an announced activation as the warning says it.
#[cfg(feature = "node")]
fn seats_text(counted: Option<exchange::Announced>) -> String {
    counted.map_or_else(String::new, |counted| {
        format!(
            " ({} of {} seated validators announce it)",
            counted.seats, counted.of
        )
    })
}

#[cfg(not(feature = "node"))]
fn seats_text(counted: Option<exchange::Announced>) -> String {
    counted.map_or_else(String::new, |never| match never {})
}

/// Whether two nodes whose hellos state these protocol versions and announced activations can talk,
/// from the two hellos alone: the versions are equal, or exactly one side announces an activation
/// whose version equals the other side's protocol version (the announcing side is about to pass
/// what the other has passed). A node that knows its milestones also admits what they state at
/// another tip ([`compatible_on`]).
pub fn compatible(local: &Hello, remote: &Hello) -> bool {
    compatible_with(local.protocol_version, local.next, remote)
}

/// Whether this node, which states `local` and whose milestones are `schedule` (none for a side
/// that judges by the hellos alone), and a peer that states `remote` can talk: [`compatible`], or
/// the peer states exactly what a node on `schedule` states at some tip, so it is only behind or
/// ahead on the same schedule, or the peer is at this node's own next step ([`at_own_next_step`]).
/// The hello carries no tip height, so any tip of the schedule will do. Without `schedule` (a
/// forger link) only the hellos' own rule applies.
pub fn compatible_on(schedule: Option<&Milestones>, local: &Hello, remote: &Hello) -> bool {
    compatible(local, remote)
        || schedule.is_some_and(|milestones| {
            states_at_some_tip(milestones, remote.protocol_version, remote.next)
                || at_own_next_step(local.next, remote)
        })
}

/// Whether `remote` states the protocol version of `next`, the step this node announces itself:
/// the peer has passed the step this node is about to take, whatever it announces after it. Only
/// that one step: a version of a later step of this node's milestones is not admitted this way.
pub fn at_own_next_step(next: Option<(u32, u16)>, remote: &Hello) -> bool {
    next.is_some_and(|(_, version)| version == remote.protocol_version)
}

/// The protocol version of the latest entry of `milestones` at or below `tip` that sets one (1
/// when none does) and the first entry above it that sets one: what the hello of a node whose tip
/// is at `tip` states of the protocol.
pub fn announced_on(milestones: &Milestones, tip: u32) -> (u16, Option<(u32, u16)>) {
    let next = (milestones.entries().iter())
        .skip_while(|entry| entry.height <= tip)
        .find_map(|entry| Some((entry.height, entry.values.protocol_version?)));
    (milestones.protocol_at(tip), next)
}

/// Whether a node on `milestones` states `protocol` and `next` at some tip at or above height 1.
/// The pair is the same over all tips from one entry that sets a version up to the next one, so
/// the one tip to try is the last such entry below the announced height (below none: the last
/// entry), or height 1 when there is none.
pub fn states_at_some_tip(
    milestones: &Milestones,
    protocol: u16,
    next: Option<(u32, u16)>,
) -> bool {
    let tip = (milestones.entries().iter())
        .filter_map(|entry| entry.values.protocol_version.map(|_| entry.height))
        .take_while(|&height| next.is_none_or(|(at, _)| height < at))
        .last()
        .unwrap_or(1)
        .max(1);
    announced_on(milestones, tip) == (protocol, next)
}

/// Whether `milestones` set protocol `version` from `height`: a step this node knows.
pub(crate) fn schedules(milestones: &Milestones, (height, version): (u32, u16)) -> bool {
    (milestones.entries().iter())
        .any(|entry| entry.height == height && entry.values.protocol_version == Some(version))
}

fn compatible_with(protocol: u16, next: Option<(u32, u16)>, remote: &Hello) -> bool {
    if protocol == remote.protocol_version {
        return true;
    }
    match (next, remote.next) {
        (Some((_, version)), None) => version == remote.protocol_version,
        (None, Some((_, version))) => version == protocol,
        _ => false,
    }
}

/// Whether the activation `remote` announces is one this node does not know: it announces one, it
/// is not the one this node announces itself, its version is above this node's own protocol
/// version (a version this node has passed is known to it), and `schedule` does not set it (a
/// later step of this node's own milestones is known to it).
fn unknown_activation(schedule: Option<&Milestones>, local: &Hello, remote: &Hello) -> bool {
    remote.next.is_some_and(|next| {
        local.next != Some(next)
            && next.1 > local.protocol_version
            && !schedule.is_some_and(|milestones| schedules(milestones, next))
    })
}

/// Check `remote`, the hello of the peer whose authenticated key has the id `authenticated`, against
/// `local`: chain id, genesis hash, protocol compatibility, node id. The validator claim is checked
/// by the caller with [`check_validator_by_id`]. The protocol is judged by [`compatible_on`] over
/// `schedule`, this node's milestones (none judges by the two hellos alone), and a step of
/// `schedule` is no unknown activation.
pub fn check_hello(
    schedule: Option<&Milestones>,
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
    if !compatible_on(schedule, &local.hello, remote) {
        return Err(HelloRefusal::IncompatibleProtocol);
    }
    if NodeId(remote.node_id) != authenticated {
        return Err(HelloRefusal::NodeId);
    }
    Ok(Accepted {
        node_id: authenticated,
        validator: remote.validator.map(Address::from_bytes),
        unknown_activation: unknown_activation(schedule, &local.hello, remote),
        remote: remote.clone(),
    })
}

/// Read the hello in `bytes` and check it as [`check_hello`] does: the one entry the session calls
/// with the first frame's payload.
pub fn accept_hello(
    schedule: Option<&Milestones>,
    local: &LocalHello,
    bytes: &[u8],
    authenticated: NodeId,
) -> Result<Accepted, HelloRefusal> {
    let remote = hello::decode(bytes).map_err(|_| HelloRefusal::BadHello)?;
    check_hello(schedule, local, &remote, authenticated)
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
