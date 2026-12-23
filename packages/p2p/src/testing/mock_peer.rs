//! The mock peer: a tokio listener on one IP that answers the client's requests from a script,
//! serves a chain, or computes each answer.
//!
//! The connector keeps one session per IP, so tests that need several peers bind each mock peer
//! to its own loopback address (127.0.0.1, 127.0.0.2, ...). The peer speaks nes through the wire
//! crate on the server side of tungstenite: it answers the hello with its heartbeat, sends its
//! pings, and answers each request.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use heartwood_crypto::blocks::encode_header;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{self as block_codec, ListedBlock};
use heartwood_p2p_wire::codecs::{peer as peer_codec, transactions as tx_codec};
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{Common, GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::nes::{Heartbeat, Kind, Message};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::hex;
use indexmap::IndexMap;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message as Frame;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use crate::chain::ChainBlock;
use crate::handshake::{HelloRefusal, refusal_answer};
use crate::transport::{Dial, Stream};

/// What the mock peer does with one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// A response with status 200 and this payload.
    Payload(Vec<u8>),
    /// A nes error with this status and payload.
    Error {
        /// The status code.
        status: u16,
        /// The payload.
        payload: Vec<u8>,
    },
    /// Wait, then do the inner reply; later requests are answered meanwhile.
    After(Duration, Box<Reply>),
    /// No answer at all.
    Silence,
    /// Close the connection.
    Close,
}

/// The replies of a scripted mock peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// The heartbeat of the hello reply; the reference's 15 s and 5 s by default.
    pub heartbeat: Heartbeat,
    /// Server pings sent after the hello, each after its delay from the previous one.
    pub pings: Vec<Duration>,
    /// Per route, the replies to its requests in order; a route with no reply left gets
    /// [`Reply::Silence`].
    pub replies: IndexMap<RouteId, VecDeque<Reply>>,
}

impl Default for Script {
    fn default() -> Script {
        Script {
            heartbeat: Heartbeat {
                interval: 15_000,
                timeout: 5_000,
            },
            pings: Vec::new(),
            replies: IndexMap::new(),
        }
    }
}

impl Script {
    /// A script that answers nothing.
    pub fn new() -> Script {
        Script::default()
    }

    /// The script with `reply` added after the replies already set for `route`.
    pub fn on(mut self, route: RouteId, reply: Reply) -> Script {
        self.replies.entry(route).or_default().push_back(reply);
        self
    }
}

/// An answer computed for each request from its route and payload, for a peer whose replies
/// depend on the time or on what it has seen.
pub type Answer = Arc<dyn Fn(RouteId, &[u8]) -> Reply + Send + Sync>;

/// A chain the mock peer serves: getStatus from its last block, getBlocks and getCommonBlocks from
/// its blocks, getPeers from `peers`; postBlock, postTransactions and getUnconfirmedTransactions
/// are accepted with empty answers. It pings every 15 s, as the server does.
pub struct ServedChain {
    /// The blocks from height 1, in height order.
    pub blocks: Vec<ChainBlock>,
    /// The attestation objects the status carries.
    pub attestations: Vec<Vec<u8>>,
    /// The peers getPeers lists.
    pub peers: Vec<PeerAddress>,
    /// Whether the first getBlocks is answered with no block.
    pub empty_first_get_blocks: bool,
}

/// The mock peer could not start.
#[derive(Debug, Error)]
pub enum MockPeerError {
    /// The listener could not be bound.
    #[error("the mock peer cannot listen: {0}")]
    Listen(#[from] std::io::Error),
    /// The standalone process's arguments or chain directory are not usable.
    #[error("{0}")]
    Usage(String),
}

/// A running mock peer. Dropping it stops it.
pub struct MockPeer {
    address: SocketAddr,
    behaviour: Arc<Behaviour>,
    log: Arc<Mutex<Log>>,
}

#[derive(Debug, Default)]
struct Log {
    requests: Vec<(RouteId, Vec<u8>)>,
    connections: usize,
    /// The listener's and the connections' tasks, stopped with the peer.
    tasks: Vec<AbortHandle>,
}

impl std::fmt::Debug for MockPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockPeer")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

enum Answers {
    Script(Mutex<IndexMap<RouteId, VecDeque<Reply>>>),
    Chain(Box<ServedChain>, AtomicBool),
    Computed(Answer),
}

struct Behaviour {
    heartbeat: Heartbeat,
    /// The pings' delays; the last one repeats when `repeat` is set.
    pings: Vec<Duration>,
    repeat: bool,
    answers: Answers,
    /// The payload of the hello reply: the peer's own hello, empty for a peer that sends none.
    hello: Vec<u8>,
    /// A gate on the hello reply: while it holds `false` the reply is not sent.
    hello_gate: Option<watch::Receiver<bool>>,
    /// The refusal every hello is answered with instead of the peer's own.
    hello_refusal: Option<HelloRefusal>,
}

type Outbox = mpsc::UnboundedSender<Option<Frame>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MockPeer {
    /// Start a peer on `ip`, on a free port, that answers from `script`.
    pub async fn scripted(ip: IpAddr, script: Script) -> Result<MockPeer, MockPeerError> {
        let behaviour = Behaviour {
            heartbeat: script.heartbeat,
            pings: script.pings,
            repeat: false,
            answers: Answers::Script(Mutex::new(script.replies)),
            hello: Vec::new(),
            hello_gate: None,
            hello_refusal: None,
        };
        MockPeer::start((ip, 0).into(), behaviour).await
    }

    /// Start a peer on `ip`, on a free port, that serves `chain`.
    pub async fn serving(ip: IpAddr, chain: ServedChain) -> Result<MockPeer, MockPeerError> {
        MockPeer::start((ip, 0).into(), Behaviour::serving(chain)).await
    }

    /// Start a peer on `address` (port 0 for a free one) that answers each request with
    /// `answer`, and pings every 15 s as the reference's server does.
    pub async fn answering(address: SocketAddr, answer: Answer) -> Result<MockPeer, MockPeerError> {
        let behaviour = Behaviour {
            answers: Answers::Computed(answer),
            ..Behaviour::pinging()
        };
        MockPeer::start(address, behaviour).await
    }

    /// [`MockPeer::answering`], whose hello reply carries `hello` (the bytes of the peer's own
    /// hello, `heartwood_p2p_wire::hello`): a stand-in for a node that states one.
    pub async fn answering_with_hello(
        address: SocketAddr,
        answer: Answer,
        hello: Vec<u8>,
    ) -> Result<MockPeer, MockPeerError> {
        let behaviour = Behaviour {
            answers: Answers::Computed(answer),
            hello,
            ..Behaviour::pinging()
        };
        MockPeer::start(address, behaviour).await
    }

    /// [`MockPeer::answering_with_hello`], whose hello reply is held back until `gate` holds
    /// `true`: a node whose WebSocket is open and whose hello is not yet answered.
    pub async fn answering_with_held_hello(
        address: SocketAddr,
        answer: Answer,
        hello: Vec<u8>,
        gate: watch::Receiver<bool>,
    ) -> Result<MockPeer, MockPeerError> {
        let behaviour = Behaviour {
            answers: Answers::Computed(answer),
            hello,
            hello_gate: Some(gate),
            ..Behaviour::pinging()
        };
        MockPeer::start(address, behaviour).await
    }

    /// A peer that answers every hello with `refusal` (`docs/spec/wire.md`, "Refusal codes of this
    /// file"): a node that refuses the dialer's hello, as for another chain or a key it does not
    /// admit.
    pub async fn refusing_hello(
        address: SocketAddr,
        refusal: HelloRefusal,
    ) -> Result<MockPeer, MockPeerError> {
        let behaviour = Behaviour {
            hello_refusal: Some(refusal),
            ..Behaviour::pinging()
        };
        MockPeer::start(address, behaviour).await
    }

    async fn start(address: SocketAddr, behaviour: Behaviour) -> Result<MockPeer, MockPeerError> {
        let listener = TcpListener::bind(address).await?;
        let peer = MockPeer {
            address: listener.local_addr()?,
            behaviour: Arc::new(behaviour),
            log: Arc::default(),
        };
        let (behaviour, log) = (peer.behaviour.clone(), peer.log.clone());
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accept(stream, &behaviour, &log);
            }
        });
        lock(&peer.log).tasks.push(task.abort_handle());
        Ok(peer)
    }

    /// Connections to `peers` in memory, by IP, for a session or connector on tokio's paused
    /// clock, which cannot drive real sockets; an address of no peer is refused.
    pub fn dial(peers: &[&MockPeer]) -> Dial {
        let peers: Vec<_> = (peers.iter())
            .map(|peer| (peer.address.ip(), peer.behaviour.clone(), peer.log.clone()))
            .collect();
        Arc::new(move |address| {
            let peer = peers.iter().find(|(ip, _, _)| *ip == address.ip());
            let stream = peer.map(|(_, behaviour, log)| {
                let (client, server) = tokio::io::duplex(64 * 1024);
                accept(server, behaviour, log);
                Box::new(client) as Box<dyn Stream>
            });
            Box::pin(async move { stream.ok_or_else(|| io::ErrorKind::ConnectionRefused.into()) })
        })
    }

    /// The address the peer listens on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The requests received so far, in order: the route and the payload.
    pub fn requests(&self) -> Vec<(RouteId, Vec<u8>)> {
        lock(&self.log).requests.clone()
    }

    /// How many connections the peer has accepted.
    pub fn connections(&self) -> usize {
        lock(&self.log).connections
    }
}

impl Drop for MockPeer {
    fn drop(&mut self) {
        lock(&self.log).tasks.iter().for_each(AbortHandle::abort);
    }
}

/// Count and serve a new connection.
fn accept<S>(stream: S, behaviour: &Arc<Behaviour>, log: &Arc<Mutex<Log>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let task = tokio::spawn(serve(stream, behaviour.clone(), log.clone()));
    let mut log = lock(log);
    log.connections = log.connections.saturating_add(1);
    log.tasks.push(task.abort_handle());
}

/// One connection: the WebSocket handshake, then each message in turn.
async fn serve<S>(stream: S, behaviour: Arc<Behaviour>, log: Arc<Mutex<Log>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (mut sink, mut incoming) = socket.split();
    let (outbox, mut queue) = mpsc::unbounded_channel::<Option<Frame>>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(Some(frame)) = queue.recv().await {
            if sink.send(frame).await.is_err() {
                return;
            }
        }
        let _ = sink.close().await;
    });
    while let Some(Ok(Frame::Binary(bytes))) = incoming.next().await {
        let Ok(message) = Message::parse(&bytes) else {
            continue;
        };
        match message.kind {
            Kind::Hello => {
                if let Some(refused) = behaviour.hello_refusal {
                    if let Some(answer) = refusal_answer(message.id, refused) {
                        send(&outbox, &answer);
                    }
                    continue;
                }
                if let Some(gate) = &behaviour.hello_gate {
                    let mut gate = gate.clone();
                    if gate.wait_for(|open| *open).await.is_err() {
                        return;
                    }
                }
                let reply = Message::server_hello(message.id, behaviour.heartbeat, "mock".into());
                let hello = Message {
                    payload: behaviour.hello.clone(),
                    ..reply
                };
                send(&outbox, &hello);
                tasks.spawn(pings(behaviour.clone(), outbox.clone()));
            }
            Kind::Request => {
                let Some(route) = RouteId::from_id(message.path.trim_start_matches('/')) else {
                    continue;
                };
                lock(&log).requests.push((route, message.payload.clone()));
                perform(
                    behaviour.answer(route, &message.payload),
                    message.id,
                    &outbox,
                );
            }
            Kind::Ping | Kind::Error => {}
        }
    }
}

async fn pings(behaviour: Arc<Behaviour>, outbox: Outbox) {
    let mut delays = behaviour.pings.iter().copied();
    let mut last = None;
    while let Some(delay) = delays.next().or(last.filter(|_| behaviour.repeat)) {
        last = Some(delay);
        tokio::time::sleep(delay).await;
        send(&outbox, &Message::ping(0));
    }
}

/// The server side of the WebSocket upgrade on `stream`, for a peer that then writes and reads
/// raw frames: read the request and accept it. The bytes after the request are not read.
pub async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await?);
    }
    let request = String::from_utf8_lossy(&request);
    let key = (request.lines())
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .ok_or(io::ErrorKind::InvalidData)?;
    let accept = derive_accept_key(key.as_bytes());
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await
}

fn send(outbox: &Outbox, message: &Message) {
    if let Ok(bytes) = message.encode() {
        let _ = outbox.send(Some(Frame::Binary(bytes.into())));
    }
}

fn perform(reply: Reply, id: u32, outbox: &Outbox) {
    match reply {
        Reply::Payload(payload) => send(outbox, &Message::response(id, payload)),
        Reply::Error { status, payload } => send(
            outbox,
            &Message {
                status_code: status,
                ..Message::response(id, payload)
            },
        ),
        Reply::After(delay, reply) => {
            let outbox = outbox.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                perform(*reply, id, &outbox);
            });
        }
        Reply::Silence => {}
        Reply::Close => {
            let _ = outbox.send(None);
        }
    }
}

impl Behaviour {
    /// The reference server's heartbeat and pings, with no answers.
    fn pinging() -> Behaviour {
        Behaviour {
            heartbeat: Script::default().heartbeat,
            pings: vec![Duration::from_secs(15)],
            repeat: true,
            answers: Answers::Script(Mutex::default()),
            hello: Vec::new(),
            hello_gate: None,
            hello_refusal: None,
        }
    }

    fn serving(chain: ServedChain) -> Behaviour {
        let empty_first = AtomicBool::new(chain.empty_first_get_blocks);
        Behaviour {
            answers: Answers::Chain(Box::new(chain), empty_first),
            ..Behaviour::pinging()
        }
    }

    fn answer(&self, route: RouteId, payload: &[u8]) -> Reply {
        let (chain, empty_first) = match &self.answers {
            Answers::Script(replies) => {
                let reply = lock(replies).get_mut(&route).and_then(VecDeque::pop_front);
                return reply.unwrap_or(Reply::Silence);
            }
            Answers::Computed(answer) => return answer(route, payload),
            Answers::Chain(chain, empty_first) => (chain, empty_first),
        };
        let Some(tip) = chain.blocks.last() else {
            return Reply::Silence;
        };
        Reply::Payload(match route {
            RouteId::GetStatus => chain.status(tip),
            RouteId::GetPeers => {
                let peers: Vec<ListedPeer> = (chain.peers.iter())
                    .map(|peer| ListedPeer {
                        ip: Some(peer.ip.clone()),
                        port: Some(peer.port.into()),
                        ..ListedPeer::default()
                    })
                    .collect();
                peer_codec::get_peers_encode_response(&peers)
            }
            RouteId::GetCommonBlocks => {
                let ids = peer_codec::get_common_blocks_decode_request(payload)
                    .map(|request| request.ids)
                    .unwrap_or_default();
                let common = (chain.blocks.iter().rev())
                    .find(|block| ids.contains(&hex::encode(block.id.as_bytes())))
                    .map(|block| Common {
                        height: Some(block.height()),
                        id: Some(hex::encode(block.id.as_bytes())),
                        ..Common::default()
                    });
                peer_codec::get_common_blocks_encode_response(&GetCommonBlocksResponse {
                    common,
                    ..GetCommonBlocksResponse::default()
                })
            }
            RouteId::GetBlocks => {
                let request = block_codec::get_blocks_decode_request(payload).unwrap_or_default();
                let from = request.last_block_height.unwrap_or(0).saturating_add(1);
                let limit = request
                    .block_limit
                    .filter(|limit| *limit > 0)
                    .unwrap_or(400);
                let empty = empty_first.swap(false, Ordering::Relaxed);
                let listed: Vec<ListedBlock> = if empty {
                    Vec::new()
                } else {
                    (chain.blocks.iter())
                        .filter(|block| block.height() >= from)
                        .take(usize::try_from(limit).unwrap_or(usize::MAX))
                        .map(listed)
                        .collect()
                };
                block_codec::get_blocks_encode_response(&listed)
            }
            RouteId::PostBlock => block_codec::post_block_encode_response(&PostBlockResponse {
                status: Some(true),
                height: Some(tip.height()),
                ..PostBlockResponse::default()
            }),
            RouteId::GetUnconfirmedTransactions => {
                tx_codec::get_unconfirmed_transactions_encode_response(&Default::default())
            }
            RouteId::PostTransactions => tx_codec::post_transactions_encode_response(&[]),
            _ => return Reply::Silence,
        })
    }
}

impl ServedChain {
    /// The status of `tip`: its header and the attestations.
    fn status(&self, tip: &ChainBlock) -> Vec<u8> {
        peer_codec::get_status_encode_response(&peer_codec::StatusReply {
            header: encode_header(&tip.header).unwrap_or_default(),
            attestations: self.attestations.clone(),
        })
    }
}

/// A block as getBlocks lists it.
fn listed(block: &ChainBlock) -> ListedBlock {
    ListedBlock {
        block: block.bytes.clone(),
    }
}
