//! The network state the forger reads before it forges: whether this relay's peers show enough of
//! the seated validators online.
//!
//! The forging gate is a local liveness safeguard and not a consensus rule; a block's validity
//! never depends on it. A forger produces a block only when its relay counts at least
//! `activeValidators / 2 + 1` of the seated validators online (27 of 53), and the relay's separate
//! quorum check on its peers also passes (`QuorumDetails::can_forge`).
//!
//! A validator is online here when
//!
//! - its forger is linked to this relay (`attested`), or
//! - a peer presented a valid attestation of it in its status reply, and the attestation still
//!   counts: the node's round is its round or the one after, and the key is the one the state
//!   holds ([`AttestationStore::counts`]).
//!
//! Each validator counts once however many peers present it and however many keys its forger's
//! key file lists. The seated validators are those of the round of the tip plus one, the ones
//! that forge next. A validator found on several peers is read at its best peer: one at our
//! height and not forked, else the first.
//!
//! D10's forwarding window is in this count by design: an attestation counts from whichever
//! authenticated peer presents it during its round and the next, so a validator that has gone
//! silent stays counted until the end of the round after its attestation's.
//!
//! A peer's status carries its tip header and attestations and no clock reading or forging flag,
//! so `differentSlot` and `forgingNotAllowed` of the quorum details stay 0.

use heartwood_kernel::RoundShape;
use heartwood_p2p_wire::internal::{NetworkState, NetworkStateStatus, QuorumDetails};
use heartwood_primitives::{Address, hex};
use serde_json::{Value, json};

use crate::attestation::AttestationStore;
use crate::peer::Peer;
use crate::view::ChainView;

/// What the analysis reads.
pub struct AnalyzeInput<'a> {
    /// The node's chain.
    pub chain: &'a dyn ChainView,
    /// The node's peers.
    pub peers: &'a [Peer],
    /// The attestations the node holds.
    pub store: &'a AttestationStore,
    /// The validators whose forgers are linked to this node.
    pub attested: &'a [Address],
    /// The validators seated for the round after the tip's.
    pub active_next_round: &'a [Address],
    /// The node's own peer-to-peer port.
    pub port: u16,
    /// The wall clock, in milliseconds since the Unix epoch.
    pub now_ms: i64,
    /// Whether the node is in its cold start.
    pub cold_start: bool,
    /// Whether the node holds its forgers back (a relay below its persisted finality anchor): the
    /// answer is that the validators are below the minimum, with no quorum details.
    pub held: bool,
    /// The option `minimumValidatorReach`, when set.
    pub minimum_validator_reach: Option<u32>,
}

/// The analysis: the state the forger reads, and the validators found on this node.
#[derive(Debug, Clone, PartialEq)]
pub struct Analysis {
    /// The network state.
    pub state: NetworkState,
    /// The validators of this node's own forgers that the round seats.
    pub on_this_node: Vec<Address>,
}

/// The validators of `attested` that `round` seats: the forgers linked to this node that forge in
/// the next round, each once.
pub fn validators_on_this_node(attested: &[Address], round: &[Address]) -> Vec<Address> {
    let mut found: Vec<Address> = Vec::new();
    for validator in attested {
        if round.contains(validator) && !found.contains(validator) {
            found.push(*validator);
        }
    }
    found
}

/// Where a seated validator was found.
enum Carrier<'a> {
    /// A forger linked to this node: at our height by definition.
    Local,
    /// A peer that presented a valid attestation of it.
    Peer(&'a Peer),
}

impl Carrier<'_> {
    /// Whether the validator counts toward the quorum there: the carrier is at our height and not
    /// forked.
    fn has_quorum(&self, height: u32) -> bool {
        match self {
            Carrier::Local => true,
            Carrier::Peer(peer) => {
                peer.height() == Some(height)
                    && !peer.fast_verification.is_some_and(|fast| fast.forked())
            }
        }
    }
}

/// The best carrier of `validator`: the local forger, else a peer at our height and not forked,
/// else the first peer that presented it. `None` when nothing proves it online.
fn carrier<'a>(
    input: &AnalyzeInput<'a>,
    validator: &Address,
    on_this_node: &[Address],
    height: u32,
) -> Option<Carrier<'a>> {
    if on_this_node.contains(validator) {
        return Some(Carrier::Local);
    }
    let mut carriers = (input.peers.iter())
        .filter(|peer| peer.validators.contains(validator))
        .map(Carrier::Peer);
    let first = carriers.next()?;
    if !input.store.counts(input.chain, validator) {
        return None;
    }
    if first.has_quorum(height) {
        return Some(first);
    }
    carriers
        .find(|found| found.has_quorum(height))
        .or(Some(first))
}

/// A validator's name for the quorum's lists: the registered name, else its address in hex.
fn name_of(chain: &dyn ChainView, validator: &Address) -> String {
    chain
        .validator_by_address(validator)
        .map_or_else(|| hex::encode(validator.as_bytes()), |info| info.name)
}

/// The header of a peer above our height, as the quorum details keep it.
fn header_json(peer: &Peer) -> Option<Value> {
    let state = peer.state.as_ref()?;
    Some(json!({ "id": hex::encode(state.id.as_bytes()), "height": state.height() }))
}

/// Count `validator` at `carrier` into `details`, at our `height`.
fn count(details: &mut QuorumDetails, carrier: &Carrier<'_>, name: String, height: u32) {
    let peer = match carrier {
        Carrier::Local => {
            details.has_quorum = details.has_quorum.saturating_add(1);
            details.validators.has_quorum.push(name);
            return;
        }
        Carrier::Peer(peer) => peer,
    };
    let at = peer.height();
    if at != Some(height) {
        details.no_quorum = details.no_quorum.saturating_add(1);
        details.validators.no_quorum.push(name);
        if at.is_some_and(|their| their > height) {
            details.over_height = details.over_height.saturating_add(1);
            if let Some(header) = header_json(peer) {
                details
                    .over_height_block_headers
                    .insert(peer.ip.to_string(), header);
            }
        }
    } else if peer.fast_verification.is_some_and(|fast| fast.forked()) {
        details.no_quorum = details.no_quorum.saturating_add(1);
        details.forked = details.forked.saturating_add(1);
        details.validators.no_quorum.push(name);
    } else {
        details.has_quorum = details.has_quorum.saturating_add(1);
        details.validators.has_quorum.push(name);
    }
}

/// The analysis of `input`.
pub fn analyze(input: &AnalyzeInput<'_>) -> Analysis {
    let chain = input.chain;
    let tip = chain.last_block();
    let height = tip.height();
    let milestones = chain.milestones();
    let seats = u64::from(milestones.seats());
    let on_this_node = validators_on_this_node(input.attested, input.active_next_round);

    let mut seated: Vec<&Address> = Vec::new();
    for validator in input.active_next_round {
        if !seated.contains(&validator) {
            seated.push(validator);
        }
    }
    let found: Vec<(&Address, Carrier<'_>)> = seated
        .iter()
        .filter_map(|validator| {
            carrier(input, validator, &on_this_node, height).map(|found| (*validator, found))
        })
        .collect();

    let reach = input
        .minimum_validator_reach
        .map_or_else(|| (seats / 2).saturating_add(1), u64::from);
    let status = match () {
        () if input.cold_start => NetworkStateStatus::ColdStart,
        () if input.held => NetworkStateStatus::BelowMinimumValidators,
        () if u64::try_from(found.len()).unwrap_or(u64::MAX) < reach => {
            NetworkStateStatus::BelowMinimumValidators
        }
        () => NetworkStateStatus::Default,
    };
    let block_time = (milestones.at(height.saturating_add(1)).block_time)
        .map_or_else(|| RoundShape::block_time(milestones), u64::from)
        .max(1);
    let generator = chain.validator_by_address(&Address::from_bytes(tip.header.producer));
    let mut state = NetworkState {
        status,
        node_height: Some(height),
        last_block_id: Some(hex::encode(tip.id.as_bytes())),
        last_generator: generator.map(|validator| validator.name),
        last_slot_number: u64::from(tip.header.timestamp)
            .checked_div(block_time)
            .and_then(|slot| i64::try_from(slot).ok()),
        quorum_details: QuorumDetails::default(),
    };
    if status == NetworkStateStatus::Default {
        let details = &mut state.quorum_details;
        for (validator, carrier) in &found {
            count(details, carrier, name_of(chain, validator), height);
        }
        let proven: Vec<&Address> = found.iter().map(|(validator, _)| *validator).collect();
        details.validators.no_response = (seated.iter())
            .filter(|validator| !proven.contains(validator))
            .map(|validator| name_of(chain, validator))
            .collect();
    }
    Analysis {
        state,
        on_this_node,
    }
}
