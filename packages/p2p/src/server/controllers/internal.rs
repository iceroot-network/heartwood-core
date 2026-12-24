//! The internal controller: the forger's routes, which only a forger link reaches, and the two
//! attestation routes, which the reference does not have.
//!
//! Each route first admits the link: the source is in `remoteAccess` (the plugin chain's check,
//! repeated here), and the key its handshake proved is the registered consensus key of a validator
//! of this relay, active for the round or pending for the next (403 otherwise, which ends the
//! socket). The requests of one link are counted against the `rateLimit` of its key, not of its
//! address. Each then reads its body with the route's JSON reader; a body the reader refuses (a
//! field of another type than the reference's forger writes) is a 400 "Validation failed".

use std::time::Duration;

use heartwood_kernel::{debug, warning};
use heartwood_p2p_wire::internal::finality_view::{decode_request, encode_view};
use heartwood_p2p_wire::internal::{
    self, AttestationPost, EmitEvent, NetworkStateRequest, OwnLatest, OwnLatestRequest, SlotNumber,
    SlotNumberRequest,
};
use tokio::time::Instant;

use super::{ControllerParts, internal as failed, invalid};
use crate::monitor::CleanseOptions;
use crate::network_state::{AnalyzeInput, analyze};
use crate::node_services::{AttestedKeys, ForgerEvent};
use crate::server::forger_link::Link;
use crate::server::seams::{ServerRefusal, ServerRequest};

/// The answer of the routes that answer `true`.
const TRUE: &[u8] = b"true";

/// The longest network state read whose peers are asked again when the own tip moved during it.
const ASK_AGAIN_WITHIN: Duration = Duration::from_secs(1);

/// The link of the request, admitted and counted.
fn admitted(parts: &ControllerParts, request: &ServerRequest) -> Result<Link, ServerRefusal> {
    parts.attestation.admit(request, parts.options.rate_limit)
}

/// The link of a forging route: admitted, and served only while its protocol version at the block
/// after the tip is this node's own (as the round route is).
fn admitted_to_forge(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Link, ServerRefusal> {
    let link = admitted(parts, request)?;
    let tip = parts.node.chain().last_block().height();
    parts.attestation.serves_round(request, tip)?;
    Ok(link)
}

/// emitEvent: the four forger events dispatched; any other name a graceful error with a warning,
/// never a ban.
pub async fn emit_event(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted(parts, request)?;
    let emitted: EmitEvent = internal::decode(&request.payload).map_err(invalid)?;
    let name = emitted.event.clone();
    let Some(event) = ForgerEvent::from_emit(emitted) else {
        warning!(
            "The forger emitted the event {name}, which is not a forger event: not dispatched"
        );
        return Err(ServerRefusal::new(
            499,
            format!("{name} is not a forger event"),
        ));
    };
    parts.node.forger_event(event);
    Ok(TRUE.to_vec())
}

/// getCurrentRound: the round's validators, the current and next forger, the reward and the time,
/// as the reference answers them.
pub async fn get_current_round(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted(parts, request)?;
    let round = (parts.node.current_round(parts.clock.now_ms())).map_err(failed)?;
    parts
        .attestation
        .serves_round(request, round.last_block.height)?;
    Ok(internal::encode(&round))
}

/// getSlotNumber: the slot of the given timestamp, or of now, with the block time at the tip plus
/// one.
pub async fn get_slot_number(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted_to_forge(parts, request)?;
    let asked: SlotNumberRequest = internal::decode(&request.payload).map_err(invalid)?;
    let slot = (parts.node).slot_number(asked.timestamp, parts.clock.now_ms());
    Ok(internal::encode(&SlotNumber(slot)))
}

/// getOwnLatest: the height of the latest block of the validator asked for on the node's current
/// chain (0 when it has none), for the forger's previous forged height.
pub async fn get_own_latest(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted_to_forge(parts, request)?;
    let asked: OwnLatestRequest = internal::decode(&request.payload).map_err(invalid)?;
    let height = (parts.node.own_latest(&asked.validator)).map_err(failed)?;
    Ok(internal::encode(&OwnLatest {
        validator: asked.validator,
        height,
    }))
}

/// getFinalityView: the node's finality facts on its current chain and the latest block of each
/// validator asked for. A node that cannot give them answers a graceful error and keeps the link
/// (the forger's other routes need it); a node that answers other validators than the ones asked
/// is at fault.
pub async fn get_finality_view(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted_to_forge(parts, request)?;
    let asked = decode_request(&request.payload).map_err(invalid)?;
    let view = (parts.node.finality_view(asked.validators()))
        .map_err(|_| ServerRefusal::new(499, "finality view unavailable"))?;
    if !view.answers(&asked) {
        return Err(failed(()));
    }
    Ok(encode_view(&view))
}

/// getNetworkState: a forced fast cleanse without common blocks, then the network state's
/// analysis. The answer waits for the peers that can change the quorum and for no other: a slow
/// peer that carries no validator (an indexer, an explorer, a wallet) is pinged in the background
/// and costs the forger no time of its slot. When a block moved or replaced the own tip (another
/// id, at a new height or at the same one) during a cleanse of less than a second, the peers may
/// have named their tips before it reached them: they are asked once more, once only. A carrier
/// still counts only at the own tip.
pub async fn get_network_state(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted(parts, request)?;
    let asked: NetworkStateRequest = internal::decode(&request.payload).map_err(invalid)?;
    let cleanse = CleanseOptions {
        fast: true,
        force_ping: true,
        log: asked.log,
        peer_count: None,
        skip_common_blocks: true,
        quorum_only: true,
    };
    let (before, started) = (parts.node.chain().last_block().id, Instant::now());
    parts.peers.cleanse(cleanse).await;
    let moved = parts.node.chain().last_block().id != before;
    if moved && started.elapsed() < ASK_AGAIN_WITHIN {
        parts.peers.cleanse(cleanse).await;
    }
    let (chain, peers) = (parts.node.chain(), parts.peers.peers());
    let attested = parts.attestation.attested();
    let active = parts.node.active_validators_next_round().map_err(failed)?;
    let analysis = analyze(&AnalyzeInput {
        chain: chain.as_ref(),
        peers: &peers,
        store: parts.status.store(),
        attested: &attested,
        active_next_round: &active,
        port: parts.options.port,
        now_ms: parts.clock.now_ms(),
        cold_start: parts.peers.is_cold_start(),
        held: parts.node.forging_held(),
        minimum_validator_reach: parts.options.minimum_validator_reach,
    });
    if analysis.state.status == internal::NetworkStateStatus::ColdStart {
        parts.peers.complete_cold_start();
    }
    if !analysis.on_this_node.is_empty() {
        parts.peers.remove_validators(&analysis.on_this_node);
    }
    Ok(internal::encode(&analysis.state))
}

/// syncBlockchain: "Blockchain sync check WAKEUP requested by forger" at debug, then the
/// blockchain's wake-up.
pub async fn sync_blockchain(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    admitted(parts, request)?;
    debug!("Blockchain sync check WAKEUP requested by forger :bed:");
    parts.node.force_wakeup();
    Ok(TRUE.to_vec())
}

/// getAttestationRequest: the long poll of a forger's link. The round to attest the first time the
/// link's key is active for a round (once a round per link), `{"idle":true}` when the hold ends
/// with nothing to ask.
pub async fn get_attestation_request(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let link = admitted_to_forge(parts, request)?;
    let answer = parts.attestation.poll(link, request).await?;
    Ok(internal::encode(&answer))
}

/// postAttestation: an attestation object signed by the link's validator's consensus key, offered
/// to the store the status reply is served from.
pub async fn post_attestation(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let link = admitted_to_forge(parts, request)?;
    let posted: AttestationPost = internal::decode(&request.payload).map_err(invalid)?;
    parts.attestation.post(&link, &posted.attestation)?;
    Ok(TRUE.to_vec())
}
