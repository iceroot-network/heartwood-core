//! The crate's errors.
//!
//! Where the reference raises an error, the error's text (its `Display`) is the reference's
//! `${error}`, class name and message, because the reference logs and groups peers by it (the
//! cleanse's "Removed N peers because of ...").

use std::net::IpAddr;

use heartwood_p2p_wire::FrameError;
use thiserror::Error;

use crate::handshake::HelloRefusal;

/// A request on a nes session failed. Every such error but [`SessionError::NoPayload`] is of the
/// JavaScript class `Error` in the reference, so the communicator only counts it against the peer
/// ([`SessionError::js_class`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    /// The request's timeout expired: "Request timed out".
    #[error("Error: Request timed out")]
    Timeout,
    /// The connection closed while the request was pending, a close for a message above the
    /// receive limit (1009) included: "Request failed - server disconnected".
    #[error("Error: Request failed - server disconnected")]
    Disconnect,
    /// The server answered with a status of 400 or more: the status and the first 512 bytes of the
    /// payload as text.
    #[error("Error: {payload}")]
    Server {
        /// The response's status code.
        status: u16,
        /// The first 512 bytes of the response's payload, as text.
        payload: String,
    },
    /// The accepting side answered this node's hello with the code of its refusal (status 403 and
    /// one of the answered codes of the wire specification as the whole payload). Only the reply to
    /// the hello is read this way; an error reply to any other request stays a
    /// [`SessionError::Server`]. The text is the one the same reply had as a server error.
    #[error("Error: {}", .0.code())]
    HelloRefusedByPeer(HelloRefusal),
    /// The server broke the nes protocol, or sent what the reference's client reports as such;
    /// the connector terminates and forgets the connection, and the requests pending on it fail
    /// with this error (the reference fails them as disconnected, of the same class). A WebSocket
    /// ping or pong ends the connection without a report, and the requests pending on it fail with
    /// [`ProtocolError::ControlFrame`].
    #[error("Error: {0}")]
    Protocol(ProtocolError),
    /// The WebSocket could not be opened, or failed: the transport's error, as text.
    #[error("Error: {0}")]
    Ws(String),
    /// A hello answered the request: the reference resolves the request with nothing, and its
    /// communicator then fails to read the payload, with the class `TypeError`.
    #[error("TypeError: Cannot read properties of undefined (reading 'payload')")]
    NoPayload,
}

impl SessionError {
    /// The reference's JavaScript class of the error: `Error`, the class of every error the nes
    /// client raises, except `TypeError` for a request answered with nothing.
    pub fn js_class(&self) -> &'static str {
        match self {
            SessionError::NoPayload => "TypeError",
            _ => "Error",
        }
    }
}

/// How a server broke the nes protocol, as the reference's client sees it. The session reports
/// each but [`ProtocolError::ControlFrame`] to the connector, which terminates and forgets the
/// connection. Two of them an honest server can cause, so they are no violation
/// ([`crate::scoring::Violation::of_session`]): [`ProtocolError::LateResponse`] and
/// [`ProtocolError::PingFlood`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// A response to an id that was never sent, was answered already, or timed out so long ago
    /// that the session no longer remembers it.
    #[error("Received response for unknown request")]
    UnknownRequest,
    /// A response to a request that had timed out: an honest server that answered late. The
    /// reference cannot tell it from [`ProtocolError::UnknownRequest`] and reports it the same way.
    #[error("Received response for unknown request")]
    LateResponse,
    /// A text frame.
    #[error("Received message is not a Buffer")]
    TextFrame,
    /// A frame that does not parse as a nes message.
    #[error("Invalid message: {0}")]
    Frame(FrameError),
    /// A message whose type is not hello, request or ping.
    #[error("Received unknown response type")]
    UnknownType,
    /// Two server pings less than 1 s apart; an honest server's pings can arrive so when its
    /// socket or the network stalled.
    #[error("Ping exceeded limit")]
    PingFlood,
    /// A WebSocket ping or pong frame, which no reference server sends: the connection ends for
    /// good without a report, as the reference's does, and the requests pending on it fail with
    /// this error.
    #[error("Received a WebSocket control frame")]
    ControlFrame,
    /// No message within the heartbeat interval plus its timeout.
    #[error("Disconnecting due to heartbeat timeout")]
    HeartbeatTimeout,
    /// The accepting side's hello is refused (`docs/spec/wire.md`, "The hello"): the refusal's
    /// code. The attempt ends for good.
    #[error("Hello refused: {0}")]
    Hello(HelloRefusal),
}

/// A ping of a peer failed. The cleanse disconnects and forgets the peer, and acceptance refuses
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PingError {
    /// The peer did not answer getStatus, or its answer was refused.
    #[error("PeerStatusResponseError: Failed to retrieve status from peer {0}")]
    StatusResponse(IpAddr),
    /// The peer's network, version or chain did not pass verification.
    #[error("PeerVerificationFailedError: Peer verification failed")]
    VerificationFailed,
    /// The ping's deadline passed before the verification started.
    #[error("PeerPingTimeoutError: Ping timeout ({timeout_ms} ms)")]
    PingTimeout {
        /// The ping's timeout, in milliseconds.
        timeout_ms: u64,
    },
    /// The verification stopped where the reference's throws.
    #[error("Error: {0}")]
    Stopped(VerificationStopped),
}

impl PingError {
    /// Whether the peer stays after this failure: a verification left for a later round, or one
    /// that stopped on a fault of this node's own state or lookup, says nothing of the peer.
    pub const fn keeps_peer(&self) -> bool {
        matches!(
            self,
            PingError::Stopped(
                VerificationStopped::Later
                    | VerificationStopped::Lookup
                    | VerificationStopped::Verifier
            )
        )
    }
}

/// Why a peer verification stopped where the reference's throws. The ping then fails and keeps
/// the peer's last verification. The deadline's text is the reference's; the other two stand for
/// the errors the reference's block factory and database throw there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VerificationStopped {
    /// The deadline passed before a request could be sent.
    #[error("timeout elapsed before successful completion of the verification")]
    Deadline,
    /// A header of the fork segment cannot be rebuilt as a block, or its generator is no
    /// registered validator.
    #[error("a header of the peer's fork segment could not be read as a block")]
    Header,
    /// The node could not read its own chain.
    #[error("the node could not read its chain")]
    Lookup,
    /// The node could not judge a version 1 header of a fork segment: its signature verifier is
    /// unavailable (its start-up self-test has not passed, or it was given no chain), or its state
    /// resolves no key for a round it has otherwise started. A fault of this node, never of the
    /// peer.
    #[error("the node could not verify the peer's version 1 header")]
    Verifier,
    /// The verification is left for a later round and says nothing of the peer: no place of the
    /// segment fetches was free within the time it had, its fetch was held up on this side, or a
    /// block of the fork segment is in a slot that has not started by our clock. The cleanse keeps
    /// the peer and asks again.
    #[error("the verification is left for a later round")]
    Later,
}

/// The node could not read its chain for a peer's request or a verification: the node's own
/// error, as text. The P2P crate reaches the store only through [`crate::view::BlockLookup`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the node could not read its chain: {0}")]
pub struct LookupError(pub String);

/// A downloaded block could not be read as the reference reads it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DownloadError {
    /// A listed block whose bytes are not a block of the block specification.
    #[error("a listed block is refused: {source}")]
    Block {
        /// The decoder's refusal.
        source: heartwood_crypto::blocks::BlockError,
    },
    /// A downloaded block above height 1 lists more transactions than any milestone allows. The
    /// reference reads up to 501 and refuses the block only when it processes it.
    #[error("block {height} lists {count} transactions, more than the {most} any milestone allows")]
    TooManyTransactions {
        /// The height of the block.
        height: u32,
        /// How many transactions it lists.
        count: usize,
        /// The largest `block.maxTransactions` of the milestones.
        most: usize,
    },
    /// A reply holds more blocks than were asked for.
    #[error("the reply holds {got} blocks, more than the {asked} asked for")]
    TooManyBlocks {
        /// The blocks asked for.
        asked: u32,
        /// The blocks the reply holds.
        got: usize,
    },
    /// A downloaded block above height 1 is larger than any milestone allows.
    #[error("block {height} has {bytes} bytes, more than the {most} any milestone allows")]
    TooLarge {
        /// The height of the block.
        height: u32,
        /// The block's size.
        bytes: usize,
        /// The most bytes a block of the largest milestone has.
        most: u64,
    },
    /// A block of a reply is not the next height after the one before it, or does not name the
    /// one before it as its parent: no honest peer serves a run of blocks that is not a chain.
    #[error("block {height} does not follow the block before it in the reply")]
    NotChained {
        /// The height of the block.
        height: u32,
    },
}

/// The seed peers could not be gathered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SeedError {
    /// Neither `peers.json` nor its sources gave a seed: the node stops.
    #[error("No seed peers defined in peers.json")]
    NoSeeds,
    /// A peer source could not be read.
    #[error("the peer source {source_name} could not be read: {reason}")]
    Source {
        /// The source, as `peers.json` names it.
        source_name: String,
        /// Why it could not be read.
        reason: String,
    },
}

/// A p2p option of `app.json` that the reference's option schema refuses.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the p2p option {key} is not valid: {reason}")]
pub struct OptionsError {
    /// The option's key.
    pub key: String,
    /// Why it is refused.
    pub reason: String,
}
