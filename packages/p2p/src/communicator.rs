//! The peer communicator: every request the client makes, as the reference's makes it.
//!
//! Each request: the throttle (the outgoing rate limiter, rechecked every second); the codec;
//! the session, with the route's receive limit and timeout; the decode; the peer's sequential
//! error counter reset and its latency recorded; the route's reply check. Every failure is
//! counted on the peer, and at `maxPeerSequentialErrors` the peer is disconnected and forgotten.
//! The class of the error decides the rest: a reply that fails its schema and every error of
//! class `Error` are only counted; any other class (a decoder's `RangeError`, `TypeError` or
//! `SyntaxError`) also disconnects the peer, except on getBlocks and getUnconfirmedTransactions.
//!
//! | Route | Receive limit | Timeout |
//! |---|---|---|
//! | getStatus | 1 MiB (a status with every seat attested is under 200 KB) | the ping's timeout, at most 5 s |
//! | getPeers | 1 MiB (2,000 entries with node ids are under 200 KB) | 5 s |
//! | getCommonBlocks | 1 MiB | the time left, at most 5 s |
//! | getBlocks | 20 MiB, the message limit | `getBlocksTimeout` (30 s), or the caller's |
//! | getUnconfirmedTransactions | a block's transactions: `block.maxPayload` with their lengths and the message's framing | 10 s |
//! | postBlock | 1 MiB | 10 s |
//! | postTransactions | 1 MiB | 10 s, on the peer's own queue |
//!
//! A status reply with more attestations than the seats in force is refused; a block reply ends at
//! the byte limit its sender derived from `block.maxPayload` ([`heartwood_p2p_wire::limits`]), so
//! a reply holds fewer blocks than were asked when they are large, and the next request resumes
//! after the last block received.
//!
//! Beyond the reference, a failure that no honest peer produces is recorded as a protocol
//! violation ([`crate::scoring`]), and a peer with a violation in its window is asked for no
//! blocks, transactions or peers: those requests answer empty without being sent.
//!
//! A communicator needs the node's version for the headers of its requests, so it cannot be made
//! without one ([`RequestError::EmptyVersion`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_crypto::Params;
use heartwood_crypto::blocks::{BlockId, HEADER_VERSION_1, decode_header};
use heartwood_kernel::{Clock, Event};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::{blocks, peer as peer_codecs, transactions};
use heartwood_p2p_wire::errors::{DecodeError, ReplyRefused, RequestError};
use heartwood_p2p_wire::limits::{self, BlockParams};
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate};
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, CommonBlockIds, Headers};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

use crate::attestation::{self, AttestationStore};
use crate::chain::{ChainBlock, TransactionId};
use crate::download::{self, DownloadedBlock};
use crate::errors::{DownloadError, PingError, ProtocolError, SessionError};
use crate::options::P2pOptions;
use crate::peer::{PeerState, SharedPeer};
use crate::repository::PeerRepository;
use crate::scoring::{self, Violation};
use crate::seams::{Deadline, PeerClient, PeerRules, PeerTransport, StateCheck, VerifierLink};
use crate::view::{ChainView, OnlineSink, PeerEvents};

/// The most blocks one getBlocks asks for.
pub const MAX_DOWNLOAD_BLOCKS: u32 = BlockLimit::MAX;

/// The client's receive limit when a route sets none of its own: 1 MiB, as the connector's
/// sessions ([`crate::nes::client::DEFAULT_MAX_PAYLOAD`]).
const SMALL: usize = limits::SMALL_REPLY;
/// The receive limit of a getBlocks: 20 MiB, the server socket's limit.
const LARGE: usize = limits::MAX_MESSAGE_BYTES;
/// The getPeers timeout, and the longest getStatus and getCommonBlocks timeout.
const SHORT: Duration = Duration::from_secs(5);
/// The timeout of getUnconfirmedTransactions, postBlock and postTransactions.
const LONG: Duration = Duration::from_secs(10);
/// The most postTransactions batches that wait in one peer's queue.
const QUEUED_BATCHES: usize = 32;
/// The error class of a reply that fails its schema.
const VALIDATION: &str = "CoreValidationError";

/// A getBlocks request as the communicator's callers give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlocksRequest {
    /// The height after which blocks are wanted.
    pub from_height: u32,
    /// The most blocks wanted; [`MAX_DOWNLOAD_BLOCKS`] by default. A larger value asks for
    /// [`MAX_DOWNLOAD_BLOCKS`], since a reference server refuses more and bans the caller.
    pub block_limit: u32,
    /// Whether an empty answer is logged.
    pub silent: bool,
    /// The request's timeout; `getBlocksTimeout` when `None`.
    pub timeout: Option<Duration>,
}

impl BlocksRequest {
    /// The blocks after `from_height`, at most [`MAX_DOWNLOAD_BLOCKS`], with transactions, logged
    /// when empty, with the configured timeout.
    pub fn after(from_height: u32) -> BlocksRequest {
        BlocksRequest {
            from_height,
            block_limit: MAX_DOWNLOAD_BLOCKS,
            silent: false,
            timeout: None,
        }
    }
}

/// What a communicator is made of.
pub struct CommunicatorParts<T, S, R> {
    /// The sessions to peers.
    pub transport: Arc<T>,
    /// The verification of a pinged peer's state.
    pub verifier: Arc<S>,
    /// The wire's requests and reply checks, the rate limiter and the peer rules.
    pub rules: Arc<R>,
    /// The peers, which the attestations and the disconnects read and change.
    pub repository: Arc<PeerRepository>,
    /// The node's chain.
    pub chain: Arc<dyn ChainView>,
    /// The record of online validators.
    pub online: Arc<dyn OnlineSink>,
    /// The attestations the peers' status replies carry, kept for the server to serve. The node
    /// gives the status server a clone of the same store.
    pub attestations: AttestationStore,
    /// Where peer events go.
    pub events: Arc<dyn PeerEvents>,
    /// The p2p options.
    pub options: Arc<P2pOptions>,
    /// The clock: its monotonic reading times infractions, violations and pings, its wall time
    /// slots.
    pub clock: Arc<dyn Clock>,
    /// The runtime the postTransactions queues run on, so a batch can be queued from any thread.
    pub runtime: tokio::runtime::Handle,
}

/// The peer communicator.
pub struct Communicator<T, S, R> {
    shared: Arc<Shared<T, S, R>>,
}

/// A batch of a peer's postTransactions queue.
type Batch = (SharedPeer, Arc<Vec<Vec<u8>>>);

/// What the requests need, shared with the tasks of the postTransactions queues.
struct Shared<T, S, R> {
    parts: CommunicatorParts<T, S, R>,
    /// Every request's headers.
    headers: Headers,
    queues: Mutex<HashMap<IpAddr, mpsc::Sender<Batch>>>,
    /// Held through each ping's attestation step, which reads and changes every peer's keys: the
    /// reference runs each step whole, so one ping's step sees the keys the last one attributed.
    attesting: Mutex<()>,
}

/// A failed request: the reference's error class, the violation it shows, and the schema's
/// refusal when there is one.
type Failure = (&'static str, Option<Violation>, Option<ReplyRefused>);

/// The state a getStatus reply claims, and its attestation objects: the tip header must decode
/// (header version 1, the layout of the block specification), and there are at most `seats`
/// attestations, one for each validator the round seats.
fn read_status(
    reply: &peer_codecs::StatusReply,
    seats: usize,
) -> Result<(PeerState, Vec<Vec<u8>>), ReplyRefused> {
    if reply.attestations.len() > seats {
        return Err(ReplyRefused::Root);
    }
    let header = decode_header(
        &reply.header,
        |version, _| version == HEADER_VERSION_1,
        true,
    )
    .map_err(|_| ReplyRefused::Header)?;
    // Heights count from the genesis block at 1.
    if header.height == 0 {
        return Err(ReplyRefused::Header);
    }
    // A malformed attestation object is `bad_attestation`; a well-formed one that does not verify
    // is ignored later, in silence.
    if (reply.attestations.iter())
        .any(|object| heartwood_p2p_wire::attestation::decode(object).is_err())
    {
        return Err(ReplyRefused::Attestation);
    }
    let id = BlockId::of_header_bytes(&reply.header);
    Ok((PeerState { header, id }, reply.attestations.clone()))
}

/// `n` as a size.
fn size(n: impl Into<u64>) -> usize {
    usize::try_from(n.into()).unwrap_or(usize::MAX)
}

impl<T, S, R> Communicator<T, S, R> {
    /// A communicator of `parts`; [`RequestError::EmptyVersion`] when the options' version is
    /// empty, since every request carries it.
    pub fn new(parts: CommunicatorParts<T, S, R>) -> Result<Communicator<T, S, R>, RequestError> {
        let headers = Headers::new(parts.options.version.clone(), u32::from(parts.options.port))?;
        let shared = Arc::new(Shared {
            parts,
            headers,
            queues: Mutex::default(),
            attesting: Mutex::default(),
        });
        Ok(Communicator { shared })
    }
}

impl<T, S, R> Communicator<T, S, R>
where
    T: PeerTransport + 'static,
    S: StateCheck + 'static,
    R: PeerRules + 'static,
{
    /// Obtain a provisional page after a known parent. No cache, scoring, publication
    /// or fork choice input. The caller must verify every transition and the entire
    /// sealed prefix before adopting anything from this stream.
    pub async fn history_page(
        &self,
        peer: &SharedPeer,
        parent: (u32, [u8; 32]),
        limit: u32,
    ) -> Option<heartwood_p2p_wire::codecs::history::Page> {
        use heartwood_p2p_wire::codecs::history;
        let activation = heartwood_crypto::managers::config::SEALING_HEIGHT?;
        let from = parent.0.checked_add(1)?;
        let parts = &self.shared.parts;
        let identity = parts.chain.chain_identity()?;
        let payload = history::request(from, limit, &self.shared.headers)?;
        if self.shared.violator(peer) {
            return None;
        }
        let route = RouteId::GetBlocks;
        while let Some(wait) = parts.rules.throttle(peer.ip(), route, Instant::now()) {
            sleep(wait).await;
        }
        let raw = parts
            .transport
            .emit(
                peer,
                route,
                payload,
                parts.options.get_blocks_timeout,
                LARGE,
            )
            .await
            .ok()?;
        let page = history::Page::decode(&raw, &identity, from, limit)?;
        let first =
            heartwood_crypto::blocks::decode_block_head(page.blocks.first()?, |v, _| v == 1, true)
                .ok()?;
        (first.header.previous_block == parent.1
            && page.preset == history::preset(parts.chain.milestones(), activation))
        .then_some(page)
    }
}

impl<T, S, R> Shared<T, S, R>
where
    T: PeerTransport + 'static,
    S: StateCheck + 'static,
    R: PeerRules + 'static,
{
    /// The milestone in force at our last block, as the reference's configuration manager holds
    /// it.
    fn milestone(&self) -> &Params {
        self.parts.chain.milestone_at_tip()
    }

    /// Whether `peer` has a protocol violation in its window: it is then no source.
    fn violator(&self, peer: &SharedPeer) -> bool {
        let now = self.parts.clock.monotonic_ms();
        peer.with(|peer| peer.has_violation(now))
    }

    /// One request: the throttle, the codec, the session, the decode, the counter and latency,
    /// the reply check. `None` after a failure, which is counted.
    ///
    /// An amount beyond 128 bits fails at our decode; the reference decodes it, resets the
    /// counter and records the latency, and refuses it at its reply schema, so that order is kept.
    async fn emit<D, V>(
        &self,
        peer: &SharedPeer,
        request: ClientRequest,
        (timeout, limit): (Duration, usize),
        decode: impl FnOnce(&[u8]) -> Result<D, DecodeError>,
        check: impl FnOnce(D) -> Result<V, ReplyRefused>,
    ) -> Option<V> {
        let (parts, ip, route) = (&self.parts, peer.ip(), request.route());
        while let Some(wait) = parts.rules.throttle(ip, route, Instant::now()) {
            sleep(wait).await;
        }
        let payload = parts.rules.encode_request(&request, &self.headers);
        parts.transport.forget_error(ip);
        let started = Instant::now();
        let reply = parts.transport.emit(peer, route, payload, timeout, limit);
        let answered = || {
            let latency = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
            peer.with(|peer| {
                peer.sequential_errors = 0;
                peer.latency = Some(latency);
                peer.hello_refused = None;
            });
        };
        let failure: Failure = match reply.await.map(|bytes| decode(&bytes)) {
            Err(error) => {
                // The code of a reply hello this node refused stays on the peer's record.
                if let SessionError::Protocol(ProtocolError::Hello(refusal)) = &error {
                    let now = parts.clock.monotonic_ms();
                    peer.with(|peer| peer.note_hello_refused(refusal.code(), now));
                }
                // The code the peer answered our hello with when it refused it.
                if let SessionError::HelloRefusedByPeer(refusal) = &error {
                    let now = parts.clock.monotonic_ms();
                    peer.with(|peer| peer.note_hello_refused_by_peer(refusal.code(), now));
                }
                (error.js_class(), Violation::of_session(&error), None)
            }
            // A codec refusal has its class; an amount beyond 128 bits has none (the reference
            // reads it, and its reply schema then refuses it).
            Ok(Err(error)) => {
                if error == DecodeError::AmountTooWide {
                    answered();
                }
                let class = error.js_class().unwrap_or(VALIDATION);
                (class, Some(Violation::of_decode(error)), None)
            }
            Ok(Ok(decoded)) => {
                answered();
                match check(decoded) {
                    Ok(value) => return Some(value),
                    Err(refused) => (VALIDATION, Some(Violation::ReplySchema), Some(refused)),
                }
            }
        };
        self.fail(peer, failure, route);
        None
    }

    /// The reference's `handleSocketError`, with the violation recorded first. The reference's
    /// getBlocks and getUnconfirmedTransactions disconnect no peer for the error's class.
    fn fail(&self, peer: &SharedPeer, (class, violation, refused): Failure, route: RouteId) {
        let ip = peer.ip();
        self.parts.transport.set_error(ip, class);
        if let Some(violation) = violation {
            scoring::record(peer, violation, self.parts.clock.monotonic_ms());
        }
        let errors = peer.with(|peer| {
            peer.sequential_errors = peer.sequential_errors.saturating_add(1);
            peer.sequential_errors
        });
        if errors >= self.parts.options.max_peer_sequential_errors {
            self.remove_peer(ip);
        }
        if let Some(refused) = refused {
            heartwood_kernel::debug!(
                "Socket data validation error (peer {ip}) : Response validation failed from peer {ip} : {refused} :warning:"
            );
        } else if class != VALIDATION
            && class != "Error"
            && !matches!(
                route,
                RouteId::GetBlocks | RouteId::GetUnconfirmedTransactions
            )
        {
            self.remove_peer(ip);
        }
    }

    /// The reference's `peer.disconnect` event and its listeners: the session terminated, the
    /// peer forgotten (its violations kept), its postTransactions queue dropped (the batches
    /// already queued are still sent, as the reference's queue keeps running).
    fn remove_peer(&self, ip: IpAddr) {
        self.parts.events.emit(Event::PeerDisconnect);
        self.parts.transport.disconnect(ip);
        self.parts.repository.forget(ip);
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        queues.remove(&ip);
    }

    async fn common_blocks(
        &self,
        peer: &SharedPeer,
        ids: &[BlockId],
        timeout: Duration,
    ) -> Option<CommonBlock> {
        let ids = CommonBlockIds::new(ids.to_vec()).ok()?;
        let timeout = if timeout.is_zero() {
            SHORT
        } else {
            timeout.min(SHORT)
        };
        let rules = &self.parts.rules;
        self.emit(
            peer,
            ClientRequest::GetCommonBlocks { ids },
            (timeout, SMALL),
            peer_codecs::get_common_blocks_decode_response,
            |reply| rules.check_common_blocks(&reply),
        )
        .await
        .flatten()
    }

    async fn get_blocks(
        &self,
        peer: &SharedPeer,
        request: BlocksRequest,
    ) -> Result<Vec<DownloadedBlock>, DownloadError> {
        self.get_blocks_within(peer, request, LARGE).await
    }

    /// [`Shared::get_blocks`] with a reply received up to `receive` bytes.
    async fn get_blocks_within(
        &self,
        peer: &SharedPeer,
        request: BlocksRequest,
        receive: usize,
    ) -> Result<Vec<DownloadedBlock>, DownloadError> {
        let parts = &self.parts;
        let (Some(last_block_height), Some(block_limit)) = (
            NonZeroU32::new(request.from_height),
            BlockLimit::new(request.block_limit.min(MAX_DOWNLOAD_BLOCKS)),
        ) else {
            return Ok(Vec::new());
        };
        // The block specification's getBlocks has no headers-only form: every block comes whole.
        let get = ClientRequest::GetBlocks {
            last_block_height,
            block_limit,
            headers_only: false,
        };
        let asked = request.block_limit.min(MAX_DOWNLOAD_BLOCKS);
        let timeout = request.timeout.filter(|timeout| !timeout.is_zero());
        let listed = self
            .emit(
                peer,
                get,
                (timeout.unwrap_or(parts.options.get_blocks_timeout), receive),
                blocks::get_blocks_decode_response,
                |mut listed| parts.rules.check_blocks(&mut listed).map(|()| listed),
            )
            .await
            .unwrap_or_default();
        if listed.is_empty() && !request.silent {
            let (ip, from) = (peer.ip(), request.from_height);
            heartwood_kernel::debug!(
                "Peer {ip} did not return any blocks via height {from} :see_no_evil:"
            );
        }
        let now = parts.clock.monotonic_ms();
        let violate = |peer: &SharedPeer| scoring::record(peer, Violation::DownloadedBlock, now);
        if listed.len() > usize::try_from(asked).unwrap_or(usize::MAX) {
            violate(peer);
            return Err(DownloadError::TooManyBlocks {
                asked,
                got: listed.len(),
            });
        }
        let largest = BlockParams::largest(parts.chain.milestones());
        let most = size(largest.max_transactions);
        let biggest = limits::max_block_bytes(largest.max_payload, largest.max_transactions);
        let mut downloaded: Vec<DownloadedBlock> = Vec::with_capacity(listed.len());
        for block in &listed {
            let read = match download::read_listed(block, peer.ip()) {
                Ok(read) => read,
                Err(error) => {
                    violate(peer);
                    return Err(error);
                }
            };
            let (height, count) = (read.height(), read.transaction_count());
            // No milestone lets a block above the genesis block hold more: no honest peer serves
            // one.
            if height > 1 && count > most {
                violate(peer);
                return Err(DownloadError::TooManyTransactions {
                    height,
                    count,
                    most,
                });
            }
            let bytes = read.block.bytes.len();
            if height > 1 && u64::try_from(bytes).unwrap_or(u64::MAX) > biggest {
                violate(peer);
                return Err(DownloadError::TooLarge {
                    height,
                    bytes,
                    most: biggest,
                });
            }
            // A run of blocks is a chain: the next height, naming the block before it.
            let chained = downloaded.last().is_none_or(|before| {
                before.height().checked_add(1) == Some(height)
                    && read.block.header.previous_block == *before.block.id.as_bytes()
            });
            if !chained {
                violate(peer);
                return Err(DownloadError::NotChained { height });
            }
            downloaded.push(read);
            if parts.chain.is_idle() {
                sleep(Duration::from_millis(1)).await;
            }
        }
        Ok(downloaded)
    }

    /// The task of one IP's postTransactions queue: each batch posted in turn, then a pause of
    /// `ceil(1000 / rateLimitPostTransactions)` ms. It ends when its queue is dropped and empty.
    async fn run_queue(self: Arc<Self>, mut batches: mpsc::Receiver<Batch>) {
        let rate = u64::from(self.parts.options.rate_limit_post_transactions);
        let spacing = Duration::from_millis(1000_u64.div_ceil(rate.max(1)));
        while let Some((peer, transactions)) = batches.recv().await {
            let transactions = Arc::unwrap_or_clone(transactions);
            let rules = &self.parts.rules;
            self.emit(
                &peer,
                ClientRequest::PostTransactions { transactions },
                (LONG, SMALL),
                transactions::post_transactions_decode_response,
                |accept| rules.check_post_transactions(&accept),
            )
            .await;
            sleep(spacing).await;
        }
    }

    /// The attestations of a successful ping, applied: the validators attributed to `peer` and
    /// the versions recorded in the online record. One step at a time across pings.
    fn attest(&self, peer: &SharedPeer, objects: &[Vec<u8>]) {
        let _step = self
            .attesting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let parts = &self.parts;
        let verdicts = attestation::verified(parts.chain.as_ref(), &parts.attestations, objects);
        peer.with(|peer| {
            peer.validators = (verdicts.verified.iter())
                .map(|record| record.validator)
                .collect();
        });
        // Only the attestations the store kept as the newest of their validator are recorded as
        // online: an older object of the window that a peer presents again changes nothing.
        for found in &verdicts.fresh {
            attestation::record(parts.online.as_ref(), found);
        }
    }
}

impl<T, S, R> PeerClient for Communicator<T, S, R>
where
    T: PeerTransport + 'static,
    S: StateCheck + 'static,
    R: PeerRules + 'static,
{
    async fn ping(
        &self,
        peer: &SharedPeer,
        timeout: Duration,
        attest: bool,
        force: bool,
        skip_common_blocks: bool,
    ) -> Result<Option<PeerState>, PingError> {
        let (shared, parts) = (&self.shared, &self.shared.parts);
        let deadline = Deadline::after(timeout);
        let now = parts.clock.monotonic_ms();
        let skip = peer.with(|peer| {
            peer.version
                .get_or_insert_with(|| parts.options.version.clone());
            peer.is_ignored(now) || (!peer.stale && peer.recently_pinged(now) && !force)
        });
        if skip {
            return Ok(None);
        }
        let seats = BlockParams::largest(parts.chain.milestones()).status_attestations();
        let status = shared
            .emit(
                peer,
                ClientRequest::GetStatus,
                (timeout.min(SHORT), SMALL),
                peer_codecs::get_status_decode_response,
                |reply| read_status(&reply, seats),
            )
            .await;
        let Some((state, objects)) = status else {
            return Err(PingError::StatusResponse(peer.ip()));
        };
        // The chain, the genesis and the protocol are checked in the hello, when the connection
        // opens, not here.
        if deadline.remaining().is_err() {
            let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            return Err(PingError::PingTimeout { timeout_ms });
        }
        let verifier = &parts.verifier;
        if skip_common_blocks {
            let result = verifier.check_state_fast(peer, &state).await;
            let result = result.map_err(PingError::Stopped)?;
            peer.with(|peer| peer.fast_verification = result);
            if result.is_none() {
                return Err(PingError::VerificationFailed);
            }
        } else {
            let result = verifier.check_state(self, peer, &state, deadline).await;
            let result = result.map_err(PingError::Stopped)?;
            peer.with(|peer| {
                peer.verification = result;
                peer.verified_tip = result.map(|_| state.id);
            });
        }
        // The full verification decides here even after a fast one (reproduced).
        if !peer.with(|peer| peer.is_verified()) {
            return Err(PingError::VerificationFailed);
        }
        let now = parts.clock.monotonic_ms();
        // A quick check reads the header only, and a header above our tip cannot be compared with
        // our chain. One that is also above what the last full verification of the peer saw must
        // not become the peer's tip, which the median, the API's sync status and the sources read:
        // any well-formed header would do. The peer keeps its verified tip, the claim stays a hint
        // that only the order of the sources reads, and the peer is marked for a full verification
        // at the next cleanse.
        let unproven = skip_common_blocks
            && peer.with(|p| {
                let ours = p.fast_verification.map_or(0, |f| f.my_height);
                state.height() > ours.max(p.verification.map_or(0, |v| v.their_height))
            });
        peer.with(|peer| {
            peer.last_pinged = Some(now);
            peer.validators.clear();
            peer.stale = unproven;
            peer.height_hint = unproven.then_some(state.height());
            if !unproven {
                peer.state = Some(state.clone());
            }
            // A fast ping that names another tip than the one the last full verification was made
            // against, on a peer that verification found on another branch, leaves that
            // verification's common height without a claim (`NetworkMonitor::tip_claims`): the
            // peer is marked for a full verification, which the next cleanse makes against the
            // new tip. A peer that goes on extending a fork is judged on fresh data, and a conflict
            // that moves with its tip is found.
            let fork_moved = peer.is_forked() && peer.verified_tip != Some(state.id);
            if skip_common_blocks
                && fork_moved
                && peer.fast_verification.is_some_and(|f| f.forked())
            {
                peer.stale = true;
            }
        });
        if attest {
            shared.attest(peer, &objects);
        }
        Ok(Some(state))
    }

    async fn get_peers(&self, peer: &SharedPeer, silent: bool) -> Option<Vec<DiscoveryCandidate>> {
        let shared = &self.shared;
        if shared.violator(peer) {
            return None;
        }
        if !silent {
            let address = peer.address();
            heartwood_kernel::debug!("Fetching a fresh peer list from http://{address}");
        }
        let rules = &shared.parts.rules;
        shared
            .emit(
                peer,
                ClientRequest::GetPeers,
                (SHORT, SMALL),
                peer_codecs::get_peers_decode_response,
                |peers| rules.check_peers(&peers),
            )
            .await
    }

    async fn has_common_blocks(
        &self,
        peer: &SharedPeer,
        ids: &[BlockId],
        timeout: Duration,
    ) -> Option<CommonBlock> {
        self.shared.common_blocks(peer, ids, timeout).await
    }

    async fn get_peer_blocks(
        &self,
        peer: &SharedPeer,
        request: BlocksRequest,
    ) -> Result<Vec<DownloadedBlock>, DownloadError> {
        if self.shared.violator(peer) {
            return Ok(Vec::new());
        }
        self.shared.get_blocks(peer, request).await
    }

    async fn get_unconfirmed_transactions(
        &self,
        peer: &SharedPeer,
        exclude: &[TransactionId],
    ) -> Vec<Vec<u8>> {
        let (shared, parts) = (&self.shared, &self.shared.parts);
        if shared.violator(peer) {
            return Vec::new();
        }
        let milestone = shared.milestone();
        let most = size(BlockParams::largest(parts.chain.milestones()).max_transactions);
        // A reply holds a block's transactions at most: the payload and their lengths, with the
        // message's framing. The milestone in force at our tip bounds what a peer at the same tip
        // sends.
        let block = BlockParams::of(milestone);
        let limit = limits::unconfirmed_reply_limit(block.max_payload, block.max_transactions);
        let exclude = exclude.to_vec();
        let reply = shared
            .emit(
                peer,
                ClientRequest::GetUnconfirmedTransactions { exclude },
                (LONG, limit),
                transactions::get_unconfirmed_transactions_decode_response,
                |reply| parts.rules.check_unconfirmed(&reply, most).map(|()| reply),
            )
            .await;
        // More than the current milestone allows discards the whole reply.
        let allowed = size(block.max_transactions);
        let transactions = reply
            .map(|reply| reply.transactions)
            .filter(|transactions| transactions.len() <= allowed)
            .unwrap_or_default();
        // A transaction above the largest `block.maxTransactionBytes` of the milestones fits no
        // block: no honest pool holds one, and the whole reply is discarded.
        let largest = BlockParams::largest(parts.chain.milestones()).max_transaction_bytes;
        let oversized = |bytes: &Vec<u8>| bytes.len() > size(largest);
        if transactions.iter().any(oversized) {
            scoring::record(
                peer,
                Violation::OversizedTransaction,
                parts.clock.monotonic_ms(),
            );
            return Vec::new();
        }
        transactions
    }

    async fn post_block(&self, peer: &SharedPeer, block: &ChainBlock) {
        let shared = &self.shared;
        let posted = Some(block.header.height);
        let block = block.bytes.clone();
        let rules = &shared.parts.rules;
        let height = shared
            .emit(
                peer,
                ClientRequest::PostBlock { block },
                (LONG, SMALL),
                blocks::post_block_decode_response,
                |reply| rules.check_post_block(&reply),
            )
            .await;
        // The reference writes the reply's height into the peer's state, where the median, the
        // chunk count and the sources' order read it, with no check: any peer that was posted a
        // block could name any height. Here it is a hint of its own, no higher than the block after
        // the posted one, which only the order of the sources reads; the state stays what the
        // peer's last ping proved.
        if let (Some(height), Some(posted)) = (height.flatten(), posted) {
            let bound = posted.saturating_add(1);
            peer.with(|peer| {
                if peer.state.is_some() {
                    peer.height_hint = Some(height.min(bound));
                }
            });
        }
    }

    fn post_transactions(&self, peer: &SharedPeer, transactions: Arc<Vec<Vec<u8>>>) {
        let shared = &self.shared;
        let mut queues = shared.queues.lock().unwrap_or_else(PoisonError::into_inner);
        let open = queues.get(&peer.ip()).filter(|queue| !queue.is_closed());
        let queue = match open.cloned() {
            Some(queue) => queue,
            None => {
                let (queue, batches) = mpsc::channel(QUEUED_BATCHES);
                let task = Arc::clone(shared).run_queue(batches);
                shared.parts.runtime.spawn(task);
                queues.insert(peer.ip(), queue.clone());
                queue
            }
        };
        drop(queues);
        // A peer that answers slowly is not given more than its queue holds: the newer batch is
        // dropped, as the transactions are broadcast again. A closed queue has nothing to send to.
        let _ = queue.try_send((peer.clone(), transactions));
    }

    fn would_throttle(&self, ip: IpAddr, route: RouteId) -> bool {
        self.shared
            .parts
            .rules
            .would_throttle(ip, route, Instant::now())
    }

    fn disconnect(&self, ip: IpAddr) {
        self.shared.parts.transport.disconnect(ip);
    }

    fn remove_peer(&self, ip: IpAddr) {
        self.shared.remove_peer(ip);
    }
}

impl<T, S, R> VerifierLink for Communicator<T, S, R>
where
    T: PeerTransport + 'static,
    S: StateCheck + 'static,
    R: PeerRules + 'static,
{
    async fn common_blocks(
        &self,
        peer: &SharedPeer,
        ids: &[BlockId],
        timeout: Duration,
    ) -> Option<CommonBlock> {
        self.shared.common_blocks(peer, ids, timeout).await
    }

    async fn blocks_after(
        &self,
        peer: &SharedPeer,
        from: u32,
        limit: u32,
        timeout: Duration,
    ) -> Vec<DownloadedBlock> {
        let shared = &self.shared;
        let request = BlocksRequest {
            block_limit: limit,
            timeout: Some(timeout.min(shared.parts.options.get_blocks_timeout)),
            ..BlocksRequest::after(from)
        };
        // A few blocks of the largest size fill the reply, not the message limit.
        let largest = BlockParams::largest(shared.parts.chain.milestones());
        let each = limits::max_block_bytes(largest.max_payload, largest.max_transactions);
        let room = size(each.saturating_add(4).saturating_mul(u64::from(limit)));
        let receive = room.saturating_add(limits::BLOCK_REPLY_MARGIN).min(LARGE);
        shared
            .get_blocks_within(peer, request, receive)
            .await
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
