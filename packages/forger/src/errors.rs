//! The crate's errors.
//!
//! [`RelayError`] carries the reference's two forger errors with their texts, which the loop logs
//! as the reference does. The others refuse a configuration, a key file, a block or a signature.

use std::path::PathBuf;

use heartwood_p2p::handshake::HelloRefusal;
use heartwood_p2p::tls::TlsError;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::attestation::BadAttestation;
use thiserror::Error;

use crate::key_signer::KeySignError;
use crate::options::RelayHost;

/// A call to a relay failed: the reference's `HostNoResponseError` and `RelayCommunicationError`,
/// with their texts.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RelayError {
    /// No host had a ready session after the selection's sweeps.
    #[error("{hosts} didn't respond. Trying again later :sparkler:")]
    HostNoResponse {
        /// The hosts' addresses, joined with commas.
        hosts: String,
    },
    /// A call failed: the session's error, the codec's refusal or the call's deadline.
    #[error("Request to {endpoint} failed, because of '{message}' :bangbang:")]
    Communication {
        /// `<hostname>:<port><<route id>>`.
        endpoint: String,
        /// The failure's message.
        message: String,
    },
}

impl RelayError {
    /// The error of a selection that found no ready host among `hosts`.
    pub fn host_no_response(hosts: &[RelayHost]) -> RelayError {
        let hosts: Vec<&str> = hosts.iter().map(|host| host.hostname.as_str()).collect();
        RelayError::HostNoResponse {
            hosts: hosts.join(","),
        }
    }

    /// The error of a call on `route` to `host` that failed with `message`.
    pub fn communication(
        host: &RelayHost,
        route: RouteId,
        message: impl Into<String>,
    ) -> RelayError {
        RelayError::Communication {
            endpoint: format!("{}:{}<{}>", host.hostname, host.port, route.id()),
            message: message.into(),
        }
    }

    /// The error of a call on `route` that the relay in use does not serve.
    pub fn not_served(route: RouteId) -> RelayError {
        RelayError::Communication {
            endpoint: format!("<{}>", route.id()),
            message: "the relay does not serve this route".to_owned(),
        }
    }

    /// Whether the relay refused the round because this forger's protocol version at the next
    /// block is not its own (`incompatible_protocol`, the wire's code for a version difference,
    /// in the answer of the round route).
    pub fn is_version_refusal(&self) -> bool {
        let code = HelloRefusal::IncompatibleProtocol.code();
        let route = format!("<{}>", RouteId::GetCurrentRound.id());
        matches!(self, RelayError::Communication { endpoint, message }
            if endpoint.ends_with(&route) && message.contains(code))
    }
}

/// The component's options were refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OptionsError {
    /// An option has the wrong type or is out of range.
    #[error("the forger option {key} is not valid: {reason}")]
    Invalid {
        /// The option's key, such as `hosts[0].port`.
        key: String,
        /// Why.
        reason: String,
    },
}

/// The forger's links could not be set up: the client was refused before it dialled anything.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LinkError {
    /// No consensus key was given: a forger with no key has nothing to link.
    #[error("the forger holds no consensus key to link with")]
    NoKeys,
    /// Two links were asked for with one key: there is one link per key and relay.
    #[error("the consensus key at position {index} is already linked")]
    RepeatedKey {
        /// The position of the second use.
        index: usize,
    },
    /// Two relays are one: the same node id, or the same address and port.
    #[error("the relay at position {index} is listed twice")]
    RepeatedRelay {
        /// The position of the second.
        index: usize,
    },
    /// No relay, or more than three, was given.
    #[error("the forger needs one to three relays, not {count}")]
    Relays {
        /// How many were given.
        count: usize,
    },
    /// The TLS profile cannot be built in this process (a key log is named, or the ML-DSA-65
    /// self-test has not passed).
    #[error("the forger cannot dial: {0}")]
    Tls(#[from] TlsError),
    /// The forger's hello cannot be written.
    #[error("the forger's hello cannot be written")]
    Hello,
}

/// The signing record could not be opened or written.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecordError {
    /// A file operation failed.
    #[error("the signing record {} cannot be written or read: {message}", path.display())]
    Io {
        /// The record's file.
        path: PathBuf,
        /// The system's error.
        message: String,
    },
    /// The file is not a signing record.
    #[error("the signing record {} is not valid: {reason}", path.display())]
    Corrupt {
        /// The record's file.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// The record belongs to another chain: the forger does not start. Both texts name the chain
    /// id and the genesis hash, as `chain id <n>, genesis hash <64 hex digits>`.
    #[error("the signing record {} is for {recorded}, not {expected}", path.display())]
    Network {
        /// The record's file.
        path: PathBuf,
        /// The chain id and genesis hash the record holds.
        recorded: String,
        /// The chain id and genesis hash of the running network.
        expected: String,
    },
    /// The single file of earlier versions and a key's file hold different blocks for one slot:
    /// the forger does not start.
    #[error(
        "the signing record {} is not valid: {} holds another block for slot {slot}",
        path.display(),
        other.display()
    )]
    Conflict {
        /// The single file.
        path: PathBuf,
        /// The key's file.
        other: PathBuf,
        /// The slot.
        slot: i64,
    },
}

/// The attester did not answer a request for an attestation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestError {
    /// The signer's key is not the key the link presents: an attestation signed on the link of
    /// another key would be taken for the wrong validator's.
    #[error("the signer's key is not the key of the link")]
    WrongKey,
    /// The forger has not seen a round yet, so it cannot tell whether a round asked for has come.
    #[error("the forger has not seen the chain's round yet")]
    RoundUnknown,
    /// The key of this link is not the validator's consensus key that is active for the round.
    #[error("the link's key is not the consensus key active for round {round}")]
    NotActive {
        /// The round asked for.
        round: u32,
    },
    /// The round is more than one after the round the forger last saw, or more than one before
    /// it: a relay asking for a round that has not come, or one far from the chain's, is not
    /// asking for an online proof.
    #[error(
        "round {round} is not the forger's round {known}, the one before it, the one after it or the round of the relay's tip"
    )]
    Window {
        /// The round asked for.
        round: u32,
        /// The round the forger last saw.
        known: u32,
    },
    /// The software version is not 1 to 32 printable ASCII bytes, or the signature is not an
    /// ML-DSA-65 signature.
    #[error("the attestation cannot be written: {0}")]
    Object(#[from] BadAttestation),
    /// A signature could not be made.
    #[error("the attestation cannot be signed: {0}")]
    Sign(#[from] KeySignError),
}
