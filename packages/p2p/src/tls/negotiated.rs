//! The assertion both sides run after the handshake.

use rustls::{CipherSuite, CommonState, HandshakeKind, NamedGroup, ProtocolVersion};

use super::TlsError;
use super::identity::NodeId;
use super::keys::public_key_of_spki;

/// Check that the connection finished the one handshake the profile admits, and return the id of
/// the peer's key:
///
/// - the handshake is over, the version is TLS 1.3 and the kind is a full handshake (a resumption,
///   and a handshake that went through a HelloRetryRequest, are refused: every session proves both
///   keys and runs the hybrid exchange with the first key share);
/// - the key exchange group is X25519MLKEM768 and the cipher suite is `TLS13_AES_256_GCM_SHA384`,
///   so a misbuilt peer that negotiated a classical group is closed;
/// - the peer presented exactly one entry, and it is the canonical `SubjectPublicKeyInfo` of an
///   ML-DSA-65 key. rustls cannot report the scheme the peer signed with after the handshake, so
///   the verifier enforces the scheme and this check looks at the key.
///
/// Both the server and the client call it before the first byte of the application is read.
pub fn assert_negotiated(connection: &CommonState) -> Result<NodeId, TlsError> {
    if connection.is_handshaking() {
        return Err(TlsError::Negotiated("the handshake is not complete"));
    }
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TlsError::Negotiated("the protocol version is not TLS 1.3"));
    }
    if connection.handshake_kind() != Some(HandshakeKind::Full) {
        return Err(TlsError::Negotiated(
            "the handshake is not a full handshake",
        ));
    }
    let group = connection
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    if group != Some(NamedGroup::X25519MLKEM768) {
        return Err(TlsError::Negotiated(
            "the key exchange group is not X25519MLKEM768",
        ));
    }
    let suite = connection
        .negotiated_cipher_suite()
        .map(|suite| suite.suite());
    if suite != Some(CipherSuite::TLS13_AES_256_GCM_SHA384) {
        return Err(TlsError::Negotiated(
            "the cipher suite is not TLS13_AES_256_GCM_SHA384",
        ));
    }
    let entries = connection
        .peer_certificates()
        .ok_or(TlsError::Negotiated("the peer presented no key"))?;
    let [entry] = entries else {
        return Err(TlsError::Negotiated(
            "the peer did not present exactly one key",
        ));
    };
    let key = public_key_of_spki(entry.as_ref())?;
    Ok(NodeId::of(&key))
}
