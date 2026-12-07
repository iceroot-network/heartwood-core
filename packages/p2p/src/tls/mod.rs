//! The TLS profile of the peer-to-peer transport (wire v2): what a connection between two nodes
//! negotiates, how a node proves who it is, and the checks that run after the handshake.
//!
//! The profile is one point, and nothing weaker can be built from this module:
//!
//! - TLS 1.3 only (rustls is built without its `tls12` feature, and the configurations name the
//!   one version anyway);
//! - the hybrid key exchange `X25519MLKEM768` only, so a classical-only peer fails inside the
//!   handshake before either side signs;
//! - the cipher suite `TLS13_AES_256_GCM_SHA384` only;
//! - ML-DSA-65 (TLS code point 0x0905) only, for the signature of the handshake;
//! - mutual authentication with raw public keys (RFC 7250): each side sends the 1,974 bytes of its
//!   node key's `SubjectPublicKeyInfo` and nothing of X.509, there is no certificate authority,
//!   and a node is named by its [`NodeId`], the hash of its key;
//! - full handshakes only: no session storage, no tickets, no resumption, no early data, no server
//!   name, no key log.
//!
//! The signature code is Heartwood's own and nothing else's: the signer ([`TlsSigningKey`]) wraps
//! the primitives crate's ML-DSA-65 signing, and the provider's one verification algorithm
//! ([`MlDsa65Tls`]) is the primitives crate's verifier. AWS-LC, through rustls, does the key
//! exchange, the record protection, the hashes and the random numbers, and the primitives crate's
//! signer calls it to sign with the node key; it is never asked to verify a peer's handshake
//! signature. A node refuses to build a configuration while the environment names a key log file
//! ([`refuse_key_log`]).
//!
//! The cost model of wire v2 is not hidden here. A client checks the server's key before it
//! signs anything, so a client pinned to a node never signs for another; a server cannot, because
//! TLS 1.3 has it sign its flight before it sees the client's key, so every client whose hello the
//! profile accepts (a HelloRetryRequest handshake included) costs the server a key exchange and
//! one signature. The listener's accept-time bans and handshake rate limits are what bound that.
//! The configurations of [`TlsProfile`] are plain rustls configurations: a caller runs them through
//! [`accept`] and [`connect`], which run the assertion of the profile before they return the stream.
//!
//! Who the peer is, as far as the node knows. The handshake proves that the peer holds the key it
//! presented, and the [`NodeId`] the assertion returns is the hash of that one key. That is all
//! it proves: an id nobody pinned is a key, not an identity. The operator's pins ([`PeerPins`])
//! tie addresses to ids; the dial ([`wss_planned`]) refuses another key at a pinned address before
//! the client signs or sends anything, and the listener ends a connection from a pinned address
//! that does not present the pinned key. [`PeerKeys`] records, per address, the id of the key the
//! last connection verified and its [`Standing`] (`Pinned` or `KeyVerified`), and nothing for a
//! connection that verified no key.
//!
//! The module does not know the chain: no hello, no genesis, no validator, no consensus key. A
//! caller decides whom to accept through a [`PeerKeyPolicy`] and what to do with the [`NodeId`]
//! the handshake returns.

mod dial;
mod identity;
mod keys;
mod negotiated;
mod pins;
mod profile;
mod session;
mod verifier;

use thiserror::Error;

pub use self::dial::{DialExpecting, DialPlan, wss, wss_expecting, wss_planned};
pub use self::identity::{NodeId, NodeIdentity, SeedSource};
#[cfg(feature = "node")]
pub(crate) use self::keys::CROSS_CHECK;
pub use self::keys::{
    ML_DSA_65_SPKI_LEN, MlDsa65Tls, Role, SPKI_PREFIX, TlsSigningKey, is_certificate_verify_input,
    public_key_of_spki, signatures_verified, spki_of, verification_algorithms,
};
pub use self::negotiated::assert_negotiated;
pub use self::pins::{
    ConflictingPins, Mismatch, PEER_KEYS_CAPACITY, PeerKey, PeerKeys, PeerPins, Standing,
};
pub use self::profile::{TlsProfile, refuse_key_log, refuse_key_log_with};
pub use self::session::{HANDSHAKE_LIMIT, accept, connect};
pub use self::verifier::{
    AllowList, AnyNode, NOT_THE_PINNED_KEY, PeerKeyPolicy, PeerKeyVerifier, PeerRefusal, Pinned,
};

/// The refusal code of the specification for a handshake or a post-handshake check that is not the
/// profile.
pub const TLS_PROFILE_VIOLATION: &str = "tls_profile_violation";

/// Why a TLS configuration cannot be built, or a connection is not one the profile admits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TlsError {
    /// The environment names a key log file (`SSLKEYLOGFILE`): a node never writes TLS secrets.
    #[error("SSLKEYLOGFILE is set: a node does not write TLS secrets to a file")]
    KeyLog,
    /// The ML-DSA-65 self-test has not passed in this process, so the verifier refuses everything.
    #[error("the ML-DSA-65 self-test has not passed in this process")]
    SelfTestMissing,
    /// A configuration could not be built.
    #[error("TLS configuration: {0}")]
    Config(String),
    /// The handshake failed or was refused by one side.
    #[error("TLS handshake: {0}")]
    Handshake(String),
    /// The handshake finished but is not the one the profile admits.
    #[error("negotiated parameters: {0}")]
    Negotiated(&'static str),
    /// The peer's key is not a canonical ML-DSA-65 raw public key.
    #[error("peer key: {0}")]
    PeerKey(&'static str),
    /// The handshake did not finish within its limit.
    #[error("the TLS handshake did not finish in time")]
    Timeout,
}

impl TlsError {
    /// The refusal code the specification gives this failure when it closes a connection: a
    /// handshake that failed or finished off the profile, or a peer key that is not canonical, is
    /// [`TLS_PROFILE_VIOLATION`]. A handshake that ran out of time is dropped without a code, and
    /// a configuration that could not be built closes no connection.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            TlsError::Handshake(_) | TlsError::Negotiated(_) | TlsError::PeerKey(_) => {
                Some(TLS_PROFILE_VIOLATION)
            }
            TlsError::KeyLog
            | TlsError::SelfTestMissing
            | TlsError::Config(_)
            | TlsError::Timeout => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_closes_a_connection_has_the_specifications_code_and_what_does_not_has_none() {
        let closes = [
            TlsError::Handshake("x".into()),
            TlsError::Negotiated("x"),
            TlsError::PeerKey("x"),
        ];
        for error in closes {
            assert_eq!(error.code(), Some("tls_profile_violation"), "{error}");
        }
        let none = [
            TlsError::KeyLog,
            TlsError::SelfTestMissing,
            TlsError::Config("x".into()),
            TlsError::Timeout,
        ];
        for error in none {
            assert_eq!(error.code(), None, "{error}");
        }
    }
}
