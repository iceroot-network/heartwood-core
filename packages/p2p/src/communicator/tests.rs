use heartwood_crypto::blocks::{BlockHeader, BodySummary, encode_header};
use heartwood_p2p_wire::attestation::{Attestation, AttestationBody};
use heartwood_p2p_wire::limits::MAX_ACTIVE_VALIDATORS;

use super::*;

/// A longest attestation object of the layout the wire specifies. Its signature bytes are not
/// checked here: the reply is judged by shape alone.
fn object() -> Vec<u8> {
    let body = AttestationBody {
        validator: [7; 32],
        round: 1,
        version: "v".repeat(32),
    };
    let attestation = Attestation {
        body,
        signature: vec![0; 3_309],
    };
    heartwood_p2p_wire::attestation::encode(&attestation).unwrap()
}

fn reply(attestations: usize) -> peer_codecs::StatusReply {
    let header = BlockHeader::genesis(
        [1; 32],
        &BodySummary {
            count: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
        },
    );
    peer_codecs::StatusReply {
        header: encode_header(&header).unwrap_or_default(),
        attestations: vec![object(); attestations],
    }
}

#[test]
fn a_status_holds_at_most_one_attestation_for_each_seat() {
    let seats = MAX_ACTIVE_VALIDATORS;
    let (state, objects) = read_status(&reply(seats), seats).unwrap();
    assert_eq!((state.header.height, objects.len()), (1, seats));
    assert_eq!(
        read_status(&reply(seats + 1), seats).map(|_| ()),
        Err(ReplyRefused::Root)
    );
    // A network with fewer seats takes fewer.
    assert!(read_status(&reply(10), 10).is_ok());
    assert!(read_status(&reply(11), 10).is_err());
    assert!(read_status(&reply(0), 10).is_ok());
}

#[test]
fn a_status_with_every_seat_attested_decodes_within_the_default_receive_limit() {
    let bytes = peer_codecs::get_status_encode_response(&reply(MAX_ACTIVE_VALIDATORS));
    assert!(bytes.len() <= limits::status_reply_limit(MAX_ACTIVE_VALIDATORS));
    assert!(bytes.len() <= SMALL);
    let decoded = peer_codecs::get_status_decode_response(&bytes).unwrap();
    assert_eq!(decoded.attestations.len(), MAX_ACTIVE_VALIDATORS);
}
