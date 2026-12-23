//! The relay client: the forger's links to its relays, one nes session over `wss://` per relay and
//! per consensus key.
//!
//! - **Pinned relays.** Every relay is dialled with its node id: the dial checks the relay's key
//!   against the id before the forger's own CertificateVerify is made, so a relay whose key does
//!   not hash to its id gets no signature from any of the forger's keys, and a forger never signs
//!   for a link that was not pinned. There is no dial without an id.
//! - **One link per consensus key.** A link presents one consensus key as its TLS client key
//!   (`docs/spec/wire.md`, "The forger link"), so a forger that holds several validators' keys
//!   keeps one session per key to each relay. The relay admits a link for the validator whose key
//!   it presents. Sessions of different keys do not replace one another.
//! - **Selection and failover.** Relays are tried in list order (at most three).
//!   [`Client::select_host`] makes up to 10 sweeps, 250 ms apart: each goes through the relays in
//!   order and takes the first where some key's session is ready; every relay it passes whose
//!   sessions are missing, or not ready after the connection timeout, gets new ones; the relays
//!   after the chosen one are left as they are. A session still inside its connection attempt is
//!   not replaced by the next sweep, since a handshake takes more than one sweep on a slow path.
//!   No ready relay after the sweeps is [`RelayError::HostNoResponse`]. The attestation routes
//!   select per key ([`KeyLink`]): a key whose sessions are down on the relay the others use moves
//!   to the next relay alone. Only these routes pass a relay over after a failed call
//!   ([`AttestLink::failed`]); the slot loop's calls pass a relay over (for every key at once) after
//!   `getCurrentRound` or `getNetworkState` fails or times out, and when the loop asks
//!   ([`RelayLink::pass_over`]); the other calls reuse the relay last selected.
//! - `getCurrentRound`, `getSlotNumber` and `syncBlockchain` select a relay first; the other
//!   calls reuse the relay last selected, on the first of the keys whose session there is ready
//!   and whose hello was accepted; a link whose calls were answered comes before one that has
//!   answered none, since a relay may accept the hello of a key it does not serve.
//! - A session has a 20 MiB receive limit, reconnects without limit with the reference's back-off
//!   and has its sockets bound to the `localAddress` option when set. Its errors are logged; a
//!   replaced session is silenced first.
//! - Each call encodes its request with the route's codec (protobuf for the three public routes,
//!   with the headers `{port: 0, version}`; JSON for the internal ones), has its deadline
//!   ([`crate::deadlines`]), and fails as [`RelayError::Communication`] with the endpoint
//!   `<hostname>:<port><<route id>>` and the nes error's message.
//! - `emitEvent` is sent only when some relay's address is a loopback address of this machine
//!   ([`is_local`]: any of `127.0.0.0/8`, and `::1` or `::ffff:127.0.0.1` however they are
//!   written), and to the selected relay; otherwise it logs "emitEvent: unable to find any local
//!   hosts" when it is called. The log lines and errors write each relay's address as configured.
//! - **The hello.** [`Client::hello`] writes the hello of a key's link: the chain, the key's node
//!   id, the validator the key belongs to and ports of 0. The nes session of the link sends it as the payload of
//!   its first frame and judges the relay's hello against the node id the relay is pinned to
//!   (chain, genesis, protocol, node id): a relay whose hello is refused ends the attempt.
//! - **The protocol version in the hello** is the one in force at the relay's tip
//!   ([`crate::versions`]). The first plain call of an accepted link, to the relay it is pinned
//!   to and to no other peer, is `getStatus`: the tip's height gives the facts the next hello of
//!   that relay states. A link is one connection (a session never reconnects by itself); a link
//!   that is gone is replaced by the next selection with a new hello, so a reconnect states the
//!   version of the tip last learned. A hello the relay refuses (it ends the connection before
//!   it answers; `incompatible_protocol` is the usual reason: a forger that starts or reconnects
//!   after two or more activations) is followed by the next version of the forger's own
//!   milestones.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use heartwood_crypto::blocks::{HEADER_VERSION_1, decode_header};
use heartwood_kernel::{debug, error, info, warning};
use heartwood_p2p::errors::{ProtocolError, SessionError};
use heartwood_p2p::handshake::{HelloExchange, LocalHello};
use heartwood_p2p::nes::{ConnectOptions, ErrorHook, Session};
use heartwood_p2p::tls::{self, DialExpecting, NodeId, NodeIdentity, TlsError};
use heartwood_p2p::transport::Dial;
use heartwood_p2p_wire::codecs::peer::{StatusReply, get_status_decode_response};
use heartwood_p2p_wire::codecs::{blocks, transactions};
use heartwood_p2p_wire::hello::{self, Hello};
use heartwood_p2p_wire::internal::finality_view::{
    self, FinalityView as WireFinalityView, FinalityViewRequest,
};
use heartwood_p2p_wire::internal::{
    self, AttestationPost, AttestationRequest, CurrentRound, EmitEvent, InternalBody, NetworkState,
    NetworkStateRequest, OwnLatest, OwnLatestRequest, SlotNumber, SlotNumberRequest,
};
use heartwood_p2p_wire::limits::{FRAME_HEADER_BYTES, MAX_SOCKET_ID_BYTES};
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, Headers};
use heartwood_p2p_wire::{RequestError, RouteId};
use heartwood_primitives::mldsa::AnyPublicKey;
use heartwood_primitives::{Address, ChainIdentity};
use tokio::time::Instant;

use crate::deadlines;
use crate::errors::{LinkError, RelayError};
use crate::options::{MAX_RELAYS, RelayHost};
use crate::seams::{AttestLink, Deadline, ForgerEvent, ForgingTransactions, RelayLink};
use crate::versions::Facts;

/// The receive limit of a session to a relay: 20 MiB, the message limit of the wire.
pub const MAX_PAYLOAD: usize = 20 * 1024 * 1024;
/// How many sweeps a host selection makes.
pub const SELECTION_SWEEPS: u32 = 10;
/// The pause between two sweeps.
pub const SWEEP_PAUSE: Duration = Duration::from_millis(250);
/// How long a session's connection (the TCP connection, the TLS handshake and the WebSocket
/// upgrade) may take; a session not ready after it is replaced by the next sweep.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// From this sweep on, a relay that is passed over is chosen when no other is ready: the others
/// have had a pause to finish connecting, and a forger with one relay waits no longer.
const FALLBACK_SWEEP: u32 = 2;
/// How long a relay is passed over after a call on it failed.
const DEMOTION: Duration = Duration::from_secs(30);
/// How often the operator is told again that a relay cannot be linked.
const WARN_EVERY: Duration = Duration::from_secs(300);
/// The code of a relay that refuses a hello for its protocol version (`wire.md`).
const INCOMPATIBLE: &str = "incompatible_protocol";
/// How many times the first plain call of a link is tried at the short pause; after that it is
/// tried at the long pause for as long as the link is up (a relay that has not booted is waited
/// for, as long as it takes to boot).
const LEARN_TRIES: u32 = 20;
const LEARN_PAUSE: Duration = Duration::from_millis(250);
const LEARN_SLOW_PAUSE: Duration = Duration::from_secs(2);
/// How long the first plain call of a link may take.
const LEARN_WITHIN: Duration = Duration::from_secs(5);
/// The session error the forger does not log.
const QUIET_ERROR: &str = "Connection terminated while waiting to connect";

/// A consensus key the forger links with: the validator it belongs to and the key, as the TLS
/// stack holds it. The key is the link's TLS client key; the relay admits the link for the
/// validator whose key it presents.
#[derive(Debug, Clone)]
pub struct LinkKey {
    /// The validator account the key is the consensus key of.
    pub validator: Address,
    /// The key.
    pub identity: NodeIdentity,
}

/// What the forger's hello says of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkFacts {
    /// The chain: its id and genesis hash.
    pub chain: ChainIdentity,
    /// The protocol version in force at the forger's tip.
    pub protocol_version: u16,
    /// The next scheduled activation, as height and version.
    pub next: Option<(u32, u16)>,
}

/// What a client connects to, and how it introduces itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOptions {
    /// The relays, in selection order: one to three, each with its node id.
    pub relays: Vec<RelayHost>,
    /// The address the sessions' sockets are bound to.
    pub local_address: Option<IpAddr>,
    /// The node's version, which the forger's public calls carry in their headers and its hello
    /// states.
    pub version: String,
    /// What the first hello to each relay says of the chain.
    pub facts: LinkFacts,
    /// The milestone entries that set a protocol version, as (height, version) by ascending
    /// height: what the later hellos state. None: every hello states `facts`.
    pub activations: Vec<(u32, u16)>,
}

/// The relay client.
pub struct Client {
    options: ClientOptions,
    keys: Vec<LinkKey>,
    /// The dial of each key, in the keys' order: pinned to the node id it is given.
    dials: Vec<DialExpecting>,
    /// `{port: 0, version}`; an empty version fails every public call.
    headers: Result<Headers, RequestError>,
    /// The sessions, `[relay][key]`, once a selection has passed the relay.
    sessions: Mutex<Vec<Vec<Option<Link>>>>,
    /// The relay the calls without a key use.
    selected: AtomicUsize,
    /// The relay each key's attestation calls use.
    key_selected: Vec<AtomicUsize>,
    /// Until when each relay is passed over, by scope (the calls without a key, then each key).
    demoted: Mutex<Vec<Vec<Option<Instant>>>>,
    /// What each relay's operator was last told of it, and when.
    warned: Vec<Told>,
    /// The same for each key's refused hellos, `[relay * keys + key]`.
    refusals: Vec<Told>,
    /// What the next hello to each relay states.
    facts: Arc<Facts>,
    disposed: AtomicBool,
}

/// What a relay's operator was last told, and when.
type Told = Arc<Mutex<Option<(String, Instant)>>>;

/// A key's session to a relay, and the switch that silences its errors once it is replaced.
struct Link {
    session: Session,
    quiet: Arc<AtomicBool>,
    opened: Instant,
    /// Whether the first attempt has ended, with a link or without: a session that is not ready
    /// then is gone, since it never connects again by itself.
    settled: Arc<AtomicBool>,
    /// Whether the relay answered the hello and it was accepted.
    accepted: Arc<AtomicBool>,
    /// Whether a call on the link was answered: an accepted hello does not say that the relay
    /// serves the key, whose first request it may refuse.
    answered: Arc<AtomicBool>,
}

impl Client {
    /// A client that links with each of `keys` to each of the relays, over TCP from the
    /// `localAddress` option when it is set. Refused when there is no key, a key twice, no relay
    /// or more than three, when the environment names a key log or the ML-DSA-65 self-test has not
    /// passed in this process (every dial would fail), or when a hello cannot be written.
    pub fn new(options: ClientOptions, keys: Vec<LinkKey>) -> Result<Client, LinkError> {
        if keys.is_empty() {
            return Err(LinkError::NoKeys);
        }
        let count = options.relays.len();
        if !(1..=MAX_RELAYS).contains(&count) {
            return Err(LinkError::Relays { count });
        }
        for (index, relay) in options.relays.iter().enumerate() {
            let earlier = options.relays.iter().take(index);
            let place = (relay.address, relay.port);
            if earlier
                .clone()
                .any(|r| r.node_id == relay.node_id || (r.address, r.port) == place)
            {
                return Err(LinkError::RepeatedRelay { index });
            }
        }
        for (index, key) in keys.iter().enumerate() {
            let id = key.identity.node_id();
            if keys.iter().take(index).any(|k| k.identity.node_id() == id) {
                return Err(LinkError::RepeatedKey { index });
            }
        }
        tls::refuse_key_log()?;
        if !heartwood_primitives::mldsa::self_test_has_passed() {
            return Err(TlsError::SelfTestMissing.into());
        }
        let local = options.local_address;
        let dials = (keys.iter())
            .map(|key| tls::wss_expecting(key.identity.clone(), None, local))
            .collect();
        let (keys_len, relays_len) = (keys.len(), options.relays.len());
        let facts = Arc::new(Facts::new(
            options.facts,
            options.activations.clone(),
            relays_len,
        ));
        let key_selected = keys.iter().map(|_| AtomicUsize::new(0)).collect();
        let sessions = (options.relays.iter())
            .map(|_| keys.iter().map(|_| None).collect())
            .collect();
        let client = Client {
            headers: Headers::new(options.version.clone(), 0),
            options,
            keys,
            dials,
            sessions: Mutex::new(sessions),
            selected: AtomicUsize::new(0),
            key_selected,
            demoted: Mutex::new(vec![vec![None; relays_len]; keys_len.saturating_add(1)]),
            warned: (0..relays_len).map(|_| Arc::default()).collect(),
            refusals: (0..relays_len.saturating_mul(keys_len))
                .map(|_| Arc::default())
                .collect(),
            facts,
            disposed: AtomicBool::new(false),
        };
        for relay in 0..relays_len {
            for key in 0..client.keys.len() {
                client.hello_for(relay, key)?;
            }
        }
        Ok(client)
    }

    /// What the next hello to relay number `relay` states of the chain: the facts of the height
    /// 1 until a link has learned the relay's tip, then the facts there.
    pub fn stated(&self, relay: usize) -> Option<LinkFacts> {
        self.facts.states(relay)
    }

    /// How many refused hellos moved a relay to the next protocol version since the forger
    /// started: 0 for a forger every relay accepted at once.
    pub fn hello_refusals(&self) -> u32 {
        self.facts.refusals()
    }

    /// The attestation routes of the link of key number `key`, or `None` for a number past the
    /// keys.
    pub fn key_link(self: &Arc<Client>, key: usize) -> Option<KeyLink> {
        let public = self.keys.get(key)?.identity.public_key().clone();
        Some(KeyLink {
            client: Arc::clone(self),
            key,
            public,
        })
    }

    /// The hello of key number `key`'s link to the first relay: the chain, the key's node id, the
    /// validator the key belongs to and ports of 0 (a forger offers no service).
    pub fn hello(&self, key: usize) -> Result<Vec<u8>, LinkError> {
        self.hello_for(0, key)
    }

    /// The hello of key number `key`'s link to relay number `relay`, with the facts its next hello
    /// states.
    pub fn hello_for(&self, relay: usize, key: usize) -> Result<Vec<u8>, LinkError> {
        let link = self.keys.get(key).ok_or(LinkError::Hello)?;
        let facts = self.facts.states(relay).ok_or(LinkError::Hello)?;
        let hello = Hello {
            chain_id: facts.chain.chain_id,
            genesis_hash: facts.chain.genesis_hash,
            protocol_version: facts.protocol_version,
            next: facts.next,
            node_id: link.identity.node_id().0,
            validator: Some(*link.validator.as_bytes()),
            p2p_port: 0,
            api_port: 0,
            indexer_port: 0,
            version: self.options.version.clone(),
        };
        hello::encode(&hello).map_err(|_| LinkError::Hello)
    }

    /// Select a relay and give it: the first, in list order, where some key's session is ready.
    pub async fn select_host(&self) -> Result<RelayHost, RelayError> {
        let relay = self.select(None).await?;
        Ok(self.host(relay))
    }

    /// The relay last selected (the first relay before any selection).
    pub fn selected(&self) -> RelayHost {
        self.host(self.selected.load(Ordering::Acquire))
    }

    /// The relay for the calls of `only` (`None`: the calls without a key). Up to 10 sweeps, then
    /// one more look at what the last sweep connected.
    async fn select(&self, only: Option<usize>) -> Result<usize, RelayError> {
        for sweep in 1..=SELECTION_SWEEPS {
            if self.disposed.load(Ordering::Acquire) {
                break;
            }
            if let Some(relay) = self.sweep(only, true, sweep >= FALLBACK_SWEEP) {
                return Ok(relay);
            }
            tokio::time::sleep(SWEEP_PAUSE).await;
        }
        if let Some(relay) = self.sweep(only, false, true) {
            return Ok(relay);
        }
        let relays = &self.options.relays;
        let listed: Vec<String> = (relays.iter())
            .map(|host| format!("{}:{}", host.hostname, host.port))
            .collect();
        let listed = serde_json::to_string(&listed).unwrap_or_default();
        debug!("No open socket connection to any host: {listed} :bangbang:");
        Err(RelayError::host_no_response(relays))
    }

    /// One pass over the relays in order: the first with a ready session that is not passed over is
    /// chosen; with `connect`, every relay before it that has none gets sessions; with `fallback`, a
    /// relay that is passed over is chosen when it is the only one ready.
    fn sweep(&self, only: Option<usize>, connect: bool, fallback: bool) -> Option<usize> {
        let mut passed_over = None;
        for index in 0..self.options.relays.len() {
            if self.ready_at(index, only, true).is_some() {
                if !self.is_demoted(index, only) {
                    self.choose(index, only);
                    return Some(index);
                }
                passed_over.get_or_insert(index);
            } else if connect {
                self.connect_missing(index, only);
            }
        }
        let relay = passed_over.filter(|_| fallback)?;
        self.choose(relay, only);
        Some(relay)
    }

    /// Pass over the relay `only` last used for a while: a call on it failed. A relay that is the
    /// only one ready is still chosen; each relay has its own deadline, so passing over a second
    /// relay does not bring the first back.
    pub(crate) fn demote(&self, only: Option<usize>) {
        let (scope, relay) = (scope_of(only), self.chosen(only));
        let now = Instant::now();
        let until = now.checked_add(DEMOTION).unwrap_or(now);
        let mut demoted = self.demoted.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = demoted.get_mut(scope).and_then(|row| row.get_mut(relay)) {
            *slot = Some(until);
        }
    }

    fn is_demoted(&self, relay: usize, only: Option<usize>) -> bool {
        let scope = scope_of(only);
        let demoted = self.demoted.lock().unwrap_or_else(PoisonError::into_inner);
        let until = demoted
            .get(scope)
            .and_then(|row| row.get(relay))
            .copied()
            .flatten();
        until.is_some_and(|until| Instant::now() < until)
    }

    /// The chosen relay's cell for the keys of `only` (`None`: every key).
    fn selection(&self, only: Option<usize>) -> Option<&AtomicUsize> {
        match only {
            None => Some(&self.selected),
            Some(key) => self.key_selected.get(key),
        }
    }

    fn choose(&self, relay: usize, only: Option<usize>) {
        if let Some(slot) = self.selection(only) {
            slot.store(relay, Ordering::Release);
        }
    }

    fn chosen(&self, only: Option<usize>) -> usize {
        self.selection(only)
            .map_or(0, |slot| slot.load(Ordering::Acquire))
    }

    fn host(&self, relay: usize) -> RelayHost {
        let relays = &self.options.relays;
        relays
            .get(relay)
            .or(relays.first())
            .cloned()
            .unwrap_or(RelayHost {
                hostname: "127.0.0.1".into(),
                address: IpAddr::from([127, 0, 0, 1]),
                port: 0,
                node_id: NodeId([0; 32]),
            })
    }

    fn sessions(&self) -> MutexGuard<'_, Vec<Vec<Option<Link>>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first ready session at `relay` among the keys of `only` (`None`: every key). With
    /// `judged` (the choice of a host) its hello must also have been answered and accepted. This
    /// differs from the reference, whose `_isReady` holds from the socket's upgrade on
    /// ([`Session::is_ready`], unchanged for every other caller): the forger does not choose a
    /// relay whose hello is not yet judged, since the relay may state another chain.
    fn ready_at(&self, relay: usize, only: Option<usize>, judged: bool) -> Option<Session> {
        let sessions = self.sessions();
        let mut links = in_scope(sessions.get(relay)?, only);
        links
            .find(|link| {
                link.session.is_ready() && (!judged || link.accepted.load(Ordering::Acquire))
            })
            .map(|link| link.session.clone())
    }

    /// New sessions at `relay` for the keys of `only` whose session is missing, or is not ready
    /// after its connection attempt had its time. The check and the replacement are one step under
    /// the lock, and none is made once the client is disposed of, so concurrent selections never
    /// replace each other's new sessions and none outlives `dispose`.
    fn connect_missing(&self, relay: usize, only: Option<usize>) {
        for key in 0..self.keys.len() {
            if only.is_some_and(|only| only != key) {
                continue;
            }
            let mut sessions = self.sessions();
            if self.disposed.load(Ordering::Acquire) {
                return;
            }
            let Some(slot) = (sessions.get_mut(relay)).and_then(|row| row.get_mut(key)) else {
                continue;
            };
            let stale = slot.as_ref().is_none_or(|link| {
                let gone = link.settled.load(Ordering::Acquire);
                !link.session.is_ready() && (gone || link.opened.elapsed() >= OPEN_TIMEOUT)
            });
            if !stale || self.facts.held_off(relay) {
                continue;
            }
            let Some(link) = self.connect(relay, key) else {
                continue;
            };
            if let Some(old) = slot.replace(link) {
                old.quiet.store(true, Ordering::Release);
                old.session.terminate();
            }
        }
    }

    /// A new session to `relay` on the link of `key`, connecting in the background.
    fn connect(&self, relay: usize, key: usize) -> Option<Link> {
        let host = self.options.relays.get(relay)?;
        let dial = Arc::clone(self.dials.get(key)?);
        let expected = host.node_id;
        let quiet = Arc::new(AtomicBool::new(false));
        let silenced = quiet.clone();
        // A dial that fails is told to the operator, whose pin may be wrong: the error says when
        // the relay's key was not the named one. A relay is told again only every few minutes,
        // however many keys and sessions fail against it.
        let (warned, replaced) = (self.warned.get(relay)?.clone(), quiet.clone());
        let dial: Dial = Arc::new(move |address| {
            let (attempt, warned, replaced) =
                (dial(address, expected), warned.clone(), replaced.clone());
            Box::pin(async move {
                let linked = attempt.await;
                if let Err(failure) = &linked
                    && !replaced.load(Ordering::Acquire)
                    && due(&warned, &failure.to_string())
                {
                    warning!("The relay at {address} could not be linked: {failure} :bangbang:");
                }
                linked
            })
        });
        // A connection attempt that timed out is not logged either: a host that hangs is silent.
        let on_error: ErrorHook = Arc::new(move |failure: SessionError| {
            let message = message(&failure);
            let quiet = message == QUIET_ERROR || matches!(failure, SessionError::Timeout);
            if !silenced.load(Ordering::Acquire) && !quiet {
                error!("{message} :bangbang:");
            }
        });
        // One connection: a link that is gone is replaced with a new hello (`connect_missing`).
        let options = ConnectOptions {
            timeout: OPEN_TIMEOUT,
            retries: 0,
            max_payload: MAX_PAYLOAD,
        };
        let address = SocketAddr::new(host.address, host.port);
        // The hello of the key's link, and the relay's judged against the id it is pinned to.
        let hello = self.hello_for(relay, key).ok()?;
        let local = LocalHello {
            hello: hello::decode(&hello).ok()?,
        };
        let stated = local.hello.protocol_version;
        let exchange = HelloExchange::new(local, Arc::new(move || Some(expected))).ok()?;
        let (session, connected) =
            Session::connect_hello(address, options, Some(exchange), on_error, dial);
        let settled = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&settled);
        let accepted = Arc::new(AtomicBool::new(false));
        let judged = Arc::clone(&accepted);
        let answered = Arc::new(AtomicBool::new(false));
        let served = Arc::clone(&answered);
        let told = Arc::clone(
            self.refusals
                .get(relay.saturating_mul(self.keys.len()).saturating_add(key))?,
        );
        let validator = (self.keys.get(key)?.validator).to_text(self.options.facts.chain.hrp);
        let (facts, asking, headers) = (
            Arc::clone(&self.facts),
            session.clone(),
            self.headers.as_ref().ok().cloned(),
        );
        // The first attempt's end is where a refused hello lands; no other hook sees it.
        tokio::spawn(async move {
            let attempt = connected.await;
            ended.store(true, Ordering::Release);
            match attempt {
                Ok(()) => {
                    judged.store(true, Ordering::Release);
                    facts.accepted(relay);
                    info!("The forger is linked to the relay at {address}");
                    // The first plain call of the link, to the relay it is pinned to: its tip.
                    // A relay that has not booted answers every route "not ready", so it is
                    // asked again while the link is up, quickly at first and then slowly.
                    if let Some(headers) = headers {
                        let mut tries = 0_u32;
                        while asking.is_ready() {
                            if let Some(height) = tip_of(&asking, &headers).await {
                                facts.learned(relay, height);
                                served.store(true, Ordering::Release);
                                break;
                            }
                            tries = tries.saturating_add(1);
                            let pause = if tries < LEARN_TRIES {
                                LEARN_PAUSE
                            } else {
                                LEARN_SLOW_PAUSE
                            };
                            tokio::time::sleep(pause).await;
                        }
                    }
                }
                // A relay that refuses the hello ends the connection before it answers (the reason
                // it gives is a close frame's text, which the session does not carry up), or
                // answers with the code. Either way, the next version of the milestones is
                // tried; a relay that closed for another reason costs at most one round of
                // versions and then a pause ([`crate::versions::CYCLE_PAUSE`]).
                Err(SessionError::Disconnect) => {
                    facts.refused(relay, stated);
                    debug!(
                        "The relay at {address} closed the connection on protocol version {stated}"
                    );
                }
                Err(SessionError::Server { payload, .. }) if payload.contains(INCOMPATIBLE) => {
                    facts.refused(relay, stated);
                    debug!("The relay at {address} refused protocol version {stated}");
                }
                Err(SessionError::HelloRefusedByPeer(refusal))
                    if refusal.code() == INCOMPATIBLE =>
                {
                    facts.refused(relay, stated);
                    debug!("The relay at {address} refused protocol version {stated}");
                }
                Err(failure @ SessionError::Protocol(ProtocolError::Hello(_))) => {
                    warning!("The relay at {address} was not linked: {failure} :bangbang:");
                }
                // Any other refusal is the relay's reason, which only this line names.
                Err(SessionError::HelloRefusedByPeer(refusal)) if due(&told, refusal.code()) => {
                    let code = refusal.code();
                    warning!(
                        "The relay at {address} refused the link of validator {validator}: {code} :bangbang:"
                    );
                }
                Err(_) => {}
            }
        });
        Some(Link {
            session,
            quiet,
            opened: Instant::now(),
            settled,
            accepted,
            answered,
        })
    }

    /// A request on the selected relay's session for `only`, answered before `deadline`.
    async fn emit(
        &self,
        route: RouteId,
        payload: Vec<u8>,
        deadline: Deadline,
        only: Option<usize>,
    ) -> Result<Vec<u8>, RelayError> {
        self.emit_within(route, payload, deadline, only, MAX_PAYLOAD)
            .await
    }

    /// [`Client::emit`] with the session's receive limit set to `receive` bytes for the answer.
    async fn emit_within(
        &self,
        route: RouteId,
        payload: Vec<u8>,
        deadline: Deadline,
        only: Option<usize>,
        receive: usize,
    ) -> Result<Vec<u8>, RelayError> {
        let relay = self.chosen(only);
        let host = self.host(relay);
        let failed = |message: &str| RelayError::communication(&host, route, message);
        let session = {
            let sessions = self.sessions();
            let row = sessions.get(relay);
            let mut links = row
                .into_iter()
                .flat_map(|row| in_scope(row, only))
                .peekable();
            if links.peek().is_none() {
                return Err(failed(
                    r#"Expected value which is "non-null and non-undefined""#,
                ));
            }
            // As the choice of the relay: a link whose hello is not yet answered and accepted
            // refuses every request. One whose calls were answered comes first.
            let ready: Vec<&Link> = (links)
                .filter(|link| link.session.is_ready() && link.accepted.load(Ordering::Acquire))
                .collect();
            (ready.iter().find(|l| l.answered.load(Ordering::Acquire)))
                .or(ready.first())
                .map(|l| (l.session.clone(), Arc::clone(&l.answered)))
        };
        let Some((session, answered)) = session else {
            return Err(failed("Failed to send message - server disconnected"));
        };
        let timeout = deadline.remaining();
        if timeout.is_zero() {
            return Err(failed("Request timed out"));
        }
        let request = session.request(route, payload, timeout, receive);
        match tokio::time::timeout_at(deadline.0, request).await {
            Ok(Ok(answer)) => {
                answered.store(true, Ordering::Release);
                Ok(answer)
            }
            Ok(Err(failure)) => Err(failed(&message(&failure))),
            Err(_) => Err(failed("Request timed out")),
        }
    }

    /// An internal route's request, read with the answer's JSON body.
    async fn call<T: InternalBody>(
        &self,
        route: RouteId,
        request: Vec<u8>,
        deadline: Deadline,
        only: Option<usize>,
    ) -> Result<T, RelayError> {
        let answer = self.emit(route, request, deadline, only).await?;
        internal::decode(&answer).map_err(|refused| self.refused(route, only, refused))
    }

    /// A public route's request, with the forger's headers.
    async fn public(
        &self,
        request: ClientRequest,
        deadline: Deadline,
    ) -> Result<Vec<u8>, RelayError> {
        let route = request.route();
        let headers =
            (self.headers.as_ref()).map_err(|refused| self.refused(route, None, refused))?;
        self.emit(route, request.encode(headers), deadline, None)
            .await
    }

    fn refused(
        &self,
        route: RouteId,
        only: Option<usize>,
        error: impl std::fmt::Display,
    ) -> RelayError {
        let host = self.host(self.chosen(only));
        RelayError::communication(&host, route, error.to_string())
    }

    /// A call whose answer is read and ignored.
    async fn ignored(
        &self,
        route: RouteId,
        request: Vec<u8>,
        only: Option<usize>,
    ) -> Result<(), RelayError> {
        let deadline = deadlines::deadline(route, Duration::ZERO);
        let answer = self.emit(route, request, deadline, only).await?;
        internal::parse(&answer)
            .map(drop)
            .map_err(|refused| self.refused(route, only, refused))
    }
}

/// Whether the relay address `address` is a loopback address of this machine: any of
/// `127.0.0.0/8`, or `::1`, an IPv4 loopback address mapped into IPv6 included. The address is the
/// parsed one, so its spelling does not matter (`0:0:0:0:0:0:0:1` is `::1`), and an address that
/// merely contains `::1` in its text, such as `2001:db8::1`, is not one.
pub fn is_local(address: IpAddr) -> bool {
    address.to_canonical().is_loopback()
}

/// The height of the tip a relay states in its answer to `getStatus` on `session`, if it answers.
async fn tip_of(session: &Session, headers: &Headers) -> Option<u32> {
    let request = ClientRequest::GetStatus.encode(headers);
    let answer = session
        .request(RouteId::GetStatus, request, LEARN_WITHIN, MAX_PAYLOAD)
        .await
        .ok()?;
    let reply = get_status_decode_response(&answer).ok()?;
    let header = decode_header(
        &reply.header,
        |version, _| version == HEADER_VERSION_1,
        true,
    );
    header.ok().map(|header| header.height)
}

/// Whether the operator is due to be told `what`, noting it when so: a text not told yet is
/// due at once, the same text again after a few minutes.
fn due(last: &Told, what: &str) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last
        .as_ref()
        .is_none_or(|(told, at)| told != what || at.elapsed() >= WARN_EVERY);
    if due {
        *last = Some((what.to_owned(), Instant::now()));
    }
    due
}

/// The row of the demotion table for the keys of `only` (`None`: every key is row 0).
fn scope_of(only: Option<usize>) -> usize {
    only.map_or(0, |key| key.saturating_add(1))
}

/// The sessions of `row` for the keys of `only` (`None`: every key).
fn in_scope(row: &[Option<Link>], only: Option<usize>) -> impl Iterator<Item = &Link> {
    (row.iter().enumerate())
        .filter(move |(key, _)| only.is_none_or(|only| only == *key))
        .filter_map(|(_, link)| link.as_ref())
}

/// A nes error's message, without the JavaScript class that its text starts with.
fn message(error: &SessionError) -> String {
    let text = error.to_string();
    let prefix = format!("{}: ", error.js_class());
    text.strip_prefix(&prefix)
        .map_or_else(|| text.clone(), str::to_owned)
}

impl RelayLink for Client {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        self.select_host().await?;
        let deadline = deadlines::deadline(RouteId::GetCurrentRound, Duration::ZERO);
        let round = self
            .call(RouteId::GetCurrentRound, b"{}".to_vec(), deadline, None)
            .await;
        if round.is_err() {
            self.demote(None);
        }
        round
    }

    async fn get_slot_number(
        &self,
        timestamp: Option<i64>,
        deadline: Deadline,
    ) -> Result<i64, RelayError> {
        self.select_host().await?;
        let request = internal::encode(&SlotNumberRequest { timestamp });
        let route = RouteId::GetSlotNumber;
        let slot: SlotNumber = self.call(route, request, deadline, None).await?;
        Ok(slot.0)
    }

    async fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        let request = internal::encode(&NetworkStateRequest { log });
        let state = (self.call(RouteId::GetNetworkState, request, deadline, None)).await;
        if state.is_err() {
            self.demote(None);
        }
        state
    }

    async fn get_own_latest(
        &self,
        validator: &Address,
        deadline: Deadline,
    ) -> Result<u32, RelayError> {
        let request = internal::encode(&OwnLatestRequest {
            validator: *validator,
        });
        let route = RouteId::GetOwnLatest;
        let answer: OwnLatest = self.call(route, request, deadline, None).await?;
        match answer.validator == *validator {
            true => Ok(answer.height),
            false => Err(self.refused(route, None, "the answer is for another validator")),
        }
    }

    async fn finality_view(
        &self,
        validators: &[Address],
        deadline: Deadline,
    ) -> Result<WireFinalityView, RelayError> {
        let route = RouteId::GetFinalityView;
        let request = FinalityViewRequest::new(validators.to_vec())
            .map_err(|refused| self.refused(route, None, refused))?;
        // The reply is at most the codec's text for as many entries as were asked, in a frame.
        let limit = finality_view::finality_view_reply_limit(validators.len());
        let room = (limit.saturating_add(FRAME_HEADER_BYTES)).saturating_add(MAX_SOCKET_ID_BYTES);
        let payload = finality_view::encode_request(&request);
        let answer = self
            .emit_within(route, payload, deadline, None, room)
            .await?;
        let view = match answer.len() <= limit {
            true => finality_view::decode_view(&answer).map_err(|e| e.to_string()),
            false => Err("the answer is longer than the validators asked allow".to_owned()),
        };
        match view {
            Ok(view) if view.answers(&request) => Ok(view),
            Ok(_) => Err(self.refused(route, None, "the answer is not for the validators asked")),
            Err(refused) => Err(self.refused(route, None, refused)),
        }
    }

    async fn get_block(
        &self,
        height: u32,
        deadline: Deadline,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        let route = RouteId::GetBlocks;
        let (Some(before), Some(limit)) = (
            NonZeroU32::new(height.saturating_sub(1)),
            BlockLimit::new(1),
        ) else {
            return Ok(None);
        };
        if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
            use heartwood_p2p_wire::codecs::history;
            let headers = self
                .headers
                .as_ref()
                .map_err(|error| self.refused(route, None, error))?;
            let bad = || self.refused(route, None, "invalid history response");
            let query = history::request(height, 1, headers).ok_or_else(bad)?;
            let answer = self.emit(route, query, deadline, None).await?;
            let page = history::Page::decode(&answer, &self.options.facts.chain, height, 1)
                .ok_or_else(bad)?;
            let block = page.blocks.into_iter().next().ok_or_else(bad)?;
            // The relay cannot authorize an identical retry. Even an ostensibly
            // full remote block supplies a bound only. Local full records still
            // resend the exact bytes that this forger committed.
            return crate::first_start::header_bound(&block)
                .map(Some)
                .ok_or_else(bad);
        }
        let request = ClientRequest::GetBlocks {
            last_block_height: before,
            block_limit: limit,
            headers_only: false,
        };
        let answer = self.public(request, deadline).await?;
        let listed = blocks::get_blocks_decode_response(&answer)
            .map_err(|refused| self.refused(route, None, refused))?;
        Ok(listed.into_iter().next().map(|listed| listed.block))
    }

    async fn get_status(&self, deadline: Deadline) -> Result<StatusReply, RelayError> {
        let answer = self.public(ClientRequest::GetStatus, deadline).await?;
        get_status_decode_response(&answer)
            .map_err(|refused| self.refused(RouteId::GetStatus, None, refused))
    }

    async fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        let request = ClientRequest::GetUnconfirmedTransactions {
            exclude: Vec::new(),
        };
        let answer = self.public(request, deadline).await?;
        let route = RouteId::GetUnconfirmedTransactions;
        let listed = transactions::get_unconfirmed_transactions_decode_response(&answer)
            .map_err(|refused| self.refused(route, None, refused))?;
        // The relay's answer always has its list, so it is never empty; a pool size it left out
        // is read as the default count of the pluraliser, 1.
        Ok(Some(ForgingTransactions {
            pool_size: listed.message.pool_size.unwrap_or(1),
            transactions: listed.transactions,
        }))
    }

    async fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) {
        let request = ClientRequest::PostBlock {
            block: bytes.to_vec(),
        };
        let posted = match self.public(request, deadline).await {
            Ok(answer) => blocks::post_block_decode_response(&answer)
                .map(drop)
                .map_err(|refused| self.refused(RouteId::PostBlock, None, refused)),
            Err(failure) => Err(failure),
        };
        if let Err(failure) = posted {
            error!("Broadcast block failed: {failure} :bangbang:");
        }
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        let host = self.select_host().await?;
        debug!("Sending wake-up check to relay node {}", host.hostname);
        let synced = self
            .ignored(RouteId::SyncBlockchain, b"{}".to_vec(), None)
            .await;
        if let Err(failure) = synced {
            error!("Could not sync check: {failure} :bangbang:");
        }
        Ok(())
    }

    fn emit_event(&self, event: ForgerEvent) -> impl Future<Output = ()> + Send {
        let local = (self.options.relays.iter()).find(|host| is_local(host.address));
        if local.is_none() {
            error!("emitEvent: unable to find any local hosts :bangbang:");
        }
        async move {
            let Some(local) = local else {
                return;
            };
            let name = event.name();
            let body = EmitEvent {
                event: name.to_owned(),
                body: event.body(),
            };
            if self
                .ignored(RouteId::EmitEvent, internal::encode(&body), None)
                .await
                .is_err()
            {
                let (hostname, port) = (&local.hostname, local.port);
                error!("Failed to emit \"{name}\" to \"{hostname}:{port}\" :bangbang:");
            }
        }
    }

    async fn relink(&self) -> bool {
        let relay = self.chosen(None);
        let mut learned = false;
        if let (Some(session), Ok(headers)) = (self.ready_at(relay, None, false), &self.headers)
            && let Some(height) = tip_of(&session, headers).await
        {
            self.facts.learned(relay, height);
            learned = true;
        }
        let row = self
            .sessions()
            .get_mut(relay)
            .map(|row| row.iter_mut().filter_map(Option::take).collect::<Vec<_>>());
        for link in row.into_iter().flatten() {
            link.quiet.store(true, Ordering::Release);
            link.session.terminate();
        }
        learned
    }

    fn pass_over(&self) {
        self.demote(None);
    }

    fn relays(&self) -> usize {
        self.options.relays.len()
    }

    fn relay_name(&self) -> Option<String> {
        let host = self.selected();
        Some(format!("{}:{}", host.hostname, host.port))
    }

    fn dispose(&self) {
        // First the flag: a selection that is making sessions re-reads it under the lock that
        // this takes next, so none is made after the sessions below are closed.
        self.disposed.store(true, Ordering::Release);
        for link in self.sessions().iter().flatten().flatten() {
            link.quiet.store(true, Ordering::Release);
            link.session.terminate();
        }
    }
}

/// The attestation routes on the link of one consensus key.
pub struct KeyLink {
    client: Arc<Client>,
    key: usize,
    public: AnyPublicKey,
}

impl AttestLink for KeyLink {
    fn presents(&self) -> AnyPublicKey {
        self.public.clone()
    }

    fn failed(&self) {
        self.client.demote(Some(self.key));
    }

    async fn select(&self) -> Result<(), RelayError> {
        self.client.select(Some(self.key)).await.map(drop)
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        let route = RouteId::GetAttestationRequest;
        let deadline = deadlines::deadline(route, Duration::ZERO);
        let only = Some(self.key);
        self.client
            .call(route, b"{}".to_vec(), deadline, only)
            .await
    }

    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        let route = RouteId::PostAttestation;
        let request = internal::encode(&AttestationPost { attestation });
        self.client.ignored(route, request, Some(self.key)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_host_is_any_loopback_address_however_it_is_written_and_only_one() {
        let local = |text: &str| is_local(text.parse().unwrap());
        for text in [
            "127.0.0.1",
            "127.0.0.10",
            "127.1.0.11",
            "127.13.0.31",
            "::1",
            "0:0:0:0:0:0:0:1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
        ] {
            assert!(local(text), "{text}");
        }
        for text in ["10.0.0.1", "192.168.1.127", "2001:db8::1", "::", "0.0.0.0"] {
            assert!(!local(text), "{text}");
        }
    }
}
