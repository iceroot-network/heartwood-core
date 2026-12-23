//! The seams between the parts of the client: each trait is implemented by one part and called by
//! others, so every part can be tested against fakes of its neighbours.
//!
//! | Trait | Implemented by | Called by |
//! |---|---|---|
//! | [`PeerTransport`] | [`crate::connector::Connector`] | the communicator |
//! | [`PeerClient`] | [`crate::communicator::Communicator`] | the acceptance, the monitor, the node |
//! | [`VerifierLink`] | [`crate::communicator::Communicator`] | the verifier |
//! | [`StateCheck`] | [`crate::verifier::PeerVerifier`] | the communicator's ping |
//! | [`PeerAcceptor`] | [`crate::processor::PeerProcessor`] | the monitor's discovery and seeding |
//! | [`PeerRules`] | [`crate::utils::rules::Rules`] | the communicator, the acceptance, the monitor |
//! | [`VerifiedKeys`] | [`crate::tls::PeerKeys`] | the monitor's list of peers |
//!
//! The asynchronous methods return `Send` futures, so they run on a multi-threaded runtime; the
//! parts are generic over these traits.

use std::cmp::Ordering;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_crypto::Params;
use heartwood_crypto::blocks::BlockId;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::errors::ReplyRefused;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate, PeerAddress, UnconfirmedReply};
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use tokio::time::Instant;

use crate::chain::{ChainBlock, TransactionId};
use crate::communicator::BlocksRequest;
use crate::download::DownloadedBlock;
use crate::errors::{DownloadError, PingError, SessionError, VerificationStopped};
use crate::peer::{FastVerification, PeerState, SharedPeer, Verification};
use crate::processor::AcceptOptions;

/// The key a peer proved to hold in the TLS handshake of its last connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedKey {
    /// The peer's node id: 64 lowercase hexadecimal digits.
    pub node_id: String,
    /// Whether the operator pinned that node id.
    pub pinned: bool,
}

/// The keys the TLS handshakes of the node's connections verified, by peer address.
pub trait VerifiedKeys: Send + Sync {
    /// The key the last `wss://` connection with `ip` verified, or none when the address has had
    /// none or its last connection was a legacy `ws://` one.
    fn verified_key(&self, ip: IpAddr) -> Option<VerifiedKey>;

    /// The node id (64 lowercase hexadecimal digits) the node's own latest dial to `ip` verified,
    /// or, when no dial to it verified one, that of its last `wss://` connection. A connection
    /// from `ip` does not change the dialled id, so that a second node behind the same address is
    /// never taken for the one the node dialled. By default the last connection's.
    fn dialed_node_id(&self, ip: IpAddr) -> Option<String> {
        self.verified_key(ip).map(|key| key.node_id)
    }

    /// Hold the entries of the node ids `node_ids` (64 lowercase hexadecimal digits each) out of
    /// the order in which a full record forgets: a flood of other peers must not make the node
    /// forget a peer it has to recognise. Does nothing by default.
    fn keep(&self, _node_ids: &[String]) {}
}

/// The time by which a peer verification must have sent its last request, on tokio's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Deadline(pub Instant);

impl Deadline {
    /// The deadline `timeout` from now (now itself if the sum overflowed, which no timeout of the
    /// reference comes near).
    pub fn after(timeout: Duration) -> Deadline {
        let now = Instant::now();
        Deadline(now.checked_add(timeout).unwrap_or(now))
    }

    /// The time left before the deadline, or [`VerificationStopped::Deadline`] when it is now or
    /// past (the reference's `throwIfPastDeadline`).
    pub fn remaining(&self) -> Result<Duration, VerificationStopped> {
        let now = Instant::now();
        if self.0 <= now {
            return Err(VerificationStopped::Deadline);
        }
        Ok(self.0.duration_since(now))
    }
}

/// The connection to peers: one nes session per peer IP.
pub trait PeerTransport: Send + Sync {
    /// Send `payload` on `route` to `peer` and wait for the response's payload. A
    /// session to the IP is opened first when there is none; the session's receive limit becomes
    /// `max_payload` and its request timeout `timeout`.
    fn emit(
        &self,
        peer: &SharedPeer,
        route: RouteId,
        payload: Vec<u8>,
        timeout: Duration,
        max_payload: usize,
    ) -> impl Future<Output = Result<Vec<u8>, SessionError>> + Send;

    /// Terminate and forget the session to `ip`, if there is one.
    fn disconnect(&self, ip: IpAddr);

    /// Record `name`, the JavaScript class of the last error, for `ip`.
    fn set_error(&self, ip: IpAddr, name: &'static str);

    /// Forget the last error of `ip`.
    fn forget_error(&self, ip: IpAddr);
}

/// The requests to peers, as the reference's peer communicator makes them. A failure is counted
/// against the peer and the caller gets the reference's empty answer, except where a method
/// returns an error.
pub trait PeerClient: Send + Sync {
    /// Ping `peer`: getStatus, the network and version checks, a verification of its chain
    /// (fast, without common blocks, when `skip_common_blocks`), then, when `attest`, the status
    /// attestations for our slot, read at that moment (the reference passes its block-time
    /// lookup and reads the slot after the verification). `None` when the peer is ignored, or was
    /// pinged recently and is not stale and `force` is off.
    fn ping(
        &self,
        peer: &SharedPeer,
        timeout: Duration,
        attest: bool,
        force: bool,
        skip_common_blocks: bool,
    ) -> impl Future<Output = Result<Option<PeerState>, PingError>> + Send;

    /// getPeers; `None` when the peer gave no valid reply.
    fn get_peers(
        &self,
        peer: &SharedPeer,
        silent: bool,
    ) -> impl Future<Output = Option<Vec<DiscoveryCandidate>>> + Send;

    /// getCommonBlocks with `ids`; the common block, or `None` for no valid reply and for
    /// `common: null`.
    fn has_common_blocks(
        &self,
        peer: &SharedPeer,
        ids: &[BlockId],
        timeout: Duration,
    ) -> impl Future<Output = Option<CommonBlock>> + Send;

    /// getBlocks; the blocks, empty when the peer gave no valid reply. A transaction that the
    /// reference's `fromBytesUnsafe` refuses fails the download ([`DownloadError`]), as the
    /// reference throws there.
    fn get_peer_blocks(
        &self,
        peer: &SharedPeer,
        request: BlocksRequest,
    ) -> impl Future<Output = Result<Vec<DownloadedBlock>, DownloadError>> + Send;

    /// getUnconfirmedTransactions without the transactions of `exclude`; the serialised
    /// transactions, empty when the peer gave no valid reply or more than the milestone allows.
    fn get_unconfirmed_transactions(
        &self,
        peer: &SharedPeer,
        exclude: &[TransactionId],
    ) -> impl Future<Output = Vec<Vec<u8>>> + Send;

    /// postBlock; a height in the reply becomes the peer's height.
    fn post_block(&self, peer: &SharedPeer, block: &ChainBlock) -> impl Future<Output = ()> + Send;

    /// Queue a postTransactions of `transactions` on the peer's own queue, whose requests are
    /// spaced by the postTransactions rate limit.
    fn post_transactions(&self, peer: &SharedPeer, transactions: Arc<Vec<Vec<u8>>>);

    /// Whether a request on `route` to `ip` would wait for the outgoing rate limiter now.
    fn would_throttle(&self, ip: IpAddr, route: RouteId) -> bool;

    /// Terminate and forget the session to `ip` (the connector's disconnect).
    fn disconnect(&self, ip: IpAddr);

    /// The reference's `peer.disconnect` event: terminate the session to `ip`, forget the peer and
    /// its postTransactions queue.
    fn remove_peer(&self, ip: IpAddr);
}

/// The two requests the verifier makes, through the communicator.
pub trait VerifierLink: Send + Sync {
    /// getCommonBlocks with `ids`: [`PeerClient::has_common_blocks`].
    fn common_blocks(
        &self,
        peer: &SharedPeer,
        ids: &[BlockId],
        timeout: Duration,
    ) -> impl Future<Output = Option<CommonBlock>> + Send;

    /// getBlocks of at most `limit` whole blocks after height `from`, within `timeout` (at most
    /// the configured getBlocks timeout), received up to the size that many blocks of the largest
    /// kind can fill; empty when the peer gave no valid reply. The reply may hold fewer blocks
    /// than asked when the byte limit cut it.
    fn blocks_after(
        &self,
        peer: &SharedPeer,
        from: u32,
        limit: u32,
        timeout: Duration,
    ) -> impl Future<Output = Vec<DownloadedBlock>> + Send;
}

/// The verification of a peer's claimed state, as the ping calls it.
pub trait StateCheck: Send + Sync {
    /// The full verification (`checkState`): the claimed tip, then the highest common block and
    /// the fork segment: the peer's blocks after it, fetched through `link` and judged by their
    /// witnesses. `None` when the state does not verify; [`VerificationStopped`] when the deadline
    /// passed before a request, the node could not read its own chain, or its signature verifier
    /// could not judge.
    fn check_state<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        claimed: &PeerState,
        deadline: Deadline,
    ) -> impl Future<Output = Result<Option<Verification>, VerificationStopped>> + Send;

    /// The fast verification (`checkStateFast`): the claimed header only; `None` when it does not
    /// verify; [`VerificationStopped::Lookup`] when the node could not read its own chain, where
    /// the reference's throws.
    fn check_state_fast(
        &self,
        peer: &SharedPeer,
        claimed: &PeerState,
    ) -> impl Future<Output = Result<Option<FastVerification>, VerificationStopped>> + Send;
}

/// The acceptance of candidate peers.
pub trait PeerAcceptor: Send + Sync {
    /// The address rules (`validatePeerIp`); `peer.ip` becomes the processed address.
    fn validate_peer_ip(&self, peer: &mut PeerAddress, options: AcceptOptions) -> bool;

    /// `validateAndAcceptPeer`: the address rules, then a ping of a known peer, or the pending
    /// mark, a ping, the port probes and the store of a new one.
    fn validate_and_accept(
        &self,
        peer: PeerAddress,
        options: AcceptOptions,
    ) -> impl Future<Output = ()> + Send;
}

/// The wire's requests and reply checks, the outgoing rate limiter and the peer rules, as the
/// communicator, the acceptance and the monitor call them. Each method is the function of the
/// same name in `heartwood_p2p_wire` or in [`crate::utils`].
pub trait PeerRules: Send + Sync {
    /// [`ClientRequest::encode`].
    fn encode_request(&self, request: &ClientRequest, headers: &Headers) -> Vec<u8>;

    /// [`heartwood_p2p_wire::replies::check_candidates`].
    fn check_peers(&self, peers: &[ListedPeer]) -> Result<Vec<DiscoveryCandidate>, ReplyRefused>;

    /// [`heartwood_p2p_wire::replies::check_common_blocks`].
    fn check_common_blocks(
        &self,
        reply: &GetCommonBlocksResponse,
    ) -> Result<Option<CommonBlock>, ReplyRefused>;

    /// [`heartwood_p2p_wire::replies::check_blocks`].
    fn check_blocks(&self, blocks: &mut [ListedBlock]) -> Result<(), ReplyRefused>;

    /// [`heartwood_p2p_wire::replies::check_post_block`].
    fn check_post_block(&self, reply: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused>;

    /// [`heartwood_p2p_wire::replies::check_unconfirmed`].
    fn check_unconfirmed(
        &self,
        reply: &UnconfirmedReply,
        max_transactions: usize,
    ) -> Result<(), ReplyRefused>;

    /// [`heartwood_p2p_wire::replies::check_post_transactions`].
    fn check_post_transactions(&self, accept: &[String]) -> Result<(), ReplyRefused>;

    /// The outgoing rate limiter's step before a request on `route` to `ip` at `now`: `None`
    /// after consuming a point, or the time to wait before asking again when the request would
    /// exceed a limit (nothing is consumed then).
    fn throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> Option<Duration>;

    /// Whether a request on `route` to `ip` at `now` would exceed a limit, without consuming.
    fn would_throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> bool;

    /// [`crate::utils::is_valid_peer::is_valid_peer`].
    fn is_valid_peer(&self, ip: &mut String, allow_private: bool, interfaces: &[IpAddr]) -> bool;

    /// [`crate::utils::is_valid_version::is_valid_version`].
    fn is_valid_version(
        &self,
        version: Option<&str>,
        milestone: &Params,
        configured: &[String],
        network_name: &str,
    ) -> bool;

    /// [`crate::utils::subnet::same_subnet`].
    fn same_subnet(&self, a: IpAddr, b: IpAddr) -> bool;

    /// [`crate::utils::npm_semver::compare`] of the releases the versions name
    /// ([`heartwood_kernel::utils::release::release_of`]): a peer of `v0.1.0-testnet.1`, which
    /// reports `4.3.1-heartwood.0.1.0`, ranks as `0.1.0`. Only the boot's log marks use it.
    fn compare_versions(&self, a: &str, b: &str) -> Option<Ordering>;
}
