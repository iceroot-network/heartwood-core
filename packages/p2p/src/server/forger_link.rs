//! The relay's side of the forger link: the internal routes admitted by the consensus key a link
//! presents (`docs/spec/wire.md`, "The forger link").
//!
//! A relay admits the internal routes only to a connection whose key is the registered consensus
//! key of a validator it hosts, active for the round or pending for the next, and whose source
//! address is in its `remoteAccess` list. A relay that does not know which validators it hosts
//! admits the key of any registered validator that has not resigned for good (and of the seated
//! ones, which a validator that resigned for good keeps until its round ends), so a validator that
//! waits for a seat can attest before it has one. There is one link per consensus key; a newer
//! link with the same key replaces the older one only after its own handshake has finished (the
//! server's one-session-per-node-id rule), and [`Links`] follows that.
//!
//! The TLS handshake proves the key, and the server hands the handlers the id of the key it proved
//! ([`NodeId::of`]); [`Admission::admit`] finds the registered key that id names. Nothing here
//! reads a signature.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use heartwood_p2p_wire::hello::{Hello, version_at};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::AnyPublicKey;

use super::seams::SessionId;
use crate::attestation::{node_round, rounds_ahead};
use crate::node_id::NodeId;
use crate::view::ChainView;

/// Why a link is not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The source address is not in `remoteAccess`.
    Address,
    /// The key is no registered consensus key of a validator this relay admits (a hosted one, or
    /// with no list any registered one that has not resigned for good), or the connection proved no
    /// key.
    UnknownKey,
    /// The key was a validator's consensus key a round ago and is neither active for the round nor
    /// pending for the next.
    NotInForce,
}

impl Refusal {
    /// The text of the refusal the route answers with.
    pub fn text(self) -> &'static str {
        match self {
            Refusal::Address => "IP unauthorised on internal route",
            Refusal::UnknownKey => "Key unauthorised on internal route",
            Refusal::NotInForce => "Consensus key not in force",
        }
    }
}

/// A link that was admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The validator the key belongs to.
    pub validator: Address,
    /// The consensus key the link presented.
    pub key: AnyPublicKey,
    /// The id of that key, the link's identity.
    pub node_id: NodeId,
    /// The node's round when the link was judged.
    pub round: u32,
    /// Whether the key is the one active for that round; otherwise it is pending for the next and
    /// signs nothing yet.
    pub active: bool,
}

/// Whether `key` is `validator`'s consensus key active for `round` (`Some(true)`) or pending for
/// the next (`Some(false)`), as the state holds the keys.
fn in_force(
    chain: &dyn ChainView,
    validator: &Address,
    round: u32,
    key: &AnyPublicKey,
) -> Option<bool> {
    let active = chain.consensus_key_for_round(validator, round);
    if active.as_ref() == Some(key) {
        return Some(true);
    }
    let ahead = rounds_ahead(chain, round);
    (ahead.iter().skip(1))
        .any(|next| chain.consensus_key_for_round(validator, *next).as_ref() == Some(key))
        .then_some(false)
}

/// The admission of forger links.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    hosted: Option<Vec<Address>>,
}

impl Admission {
    /// The admission of a relay that does not know which validators it hosts: the validators the
    /// round seats and those the next one seats.
    pub fn new() -> Admission {
        Admission::default()
    }

    /// The admission of a relay that hosts `validators` (its configuration).
    pub fn hosting(validators: Vec<Address>) -> Admission {
        Admission {
            hosted: Some(validators),
        }
    }

    /// Why `refusal` refuses a link at this relay, in words for its log: the validators it names
    /// are the hosted ones when the relay has a list, and the registered ones when it has none.
    pub fn reason(&self, refusal: Refusal) -> &'static str {
        match (refusal, &self.hosted) {
            (Refusal::Address, _) => "the source address is not in remoteAccess",
            (Refusal::NotInForce, _) => {
                "the key is neither active for this round nor pending for the next"
            }
            (Refusal::UnknownKey, Some(_)) => {
                "the key is not one of the validators this relay hosts"
            }
            (Refusal::UnknownKey, None) => {
                "the key is not the consensus key of a registered validator that has not resigned for good"
            }
        }
    }

    /// Admit the link of the key whose id is `id`, from a source that is in `remoteAccess` when
    /// `from_forger` says so. `seated` lists the validators the next round seats, read only when
    /// the relay does not know its hosted validators.
    pub fn admit(
        &self,
        chain: &dyn ChainView,
        seated: impl FnOnce() -> Vec<Address>,
        id: NodeId,
        from_forger: bool,
    ) -> Result<Link, Refusal> {
        if !from_forger {
            return Err(Refusal::Address);
        }
        let round = u32::try_from(node_round(chain)).map_err(|_| Refusal::UnknownKey)?;
        let candidates = match &self.hosted {
            Some(hosted) => hosted.clone(),
            None => {
                let mut all = chain.registered_validators();
                all.extend(chain.active_validators());
                all.extend(seated());
                all
            }
        };
        let id_of = |key: &AnyPublicKey| NodeId::of(key) == id;
        for validator in &candidates {
            for at in rounds_ahead(chain, round) {
                let Some(key) = chain.consensus_key_for_round(validator, at) else {
                    continue;
                };
                if id_of(&key) {
                    return Ok(Link {
                        validator: *validator,
                        key,
                        node_id: id,
                        round,
                        active: at == round,
                    });
                }
            }
        }
        let before = round.checked_sub(1);
        let replaced = candidates.iter().any(|validator| {
            let key = before.and_then(|earlier| chain.consensus_key_for_round(validator, earlier));
            key.is_some_and(|key| id_of(&key))
        });
        Err(if replaced {
            Refusal::NotInForce
        } else {
            Refusal::UnknownKey
        })
    }

    /// Judge an admitted `link` again at the node's round: the same link with its state now, or
    /// [`Refusal::NotInForce`] when its key is neither active for the round nor pending for the
    /// next.
    pub fn recheck(&self, chain: &dyn ChainView, link: &Link) -> Result<Link, Refusal> {
        let round = u32::try_from(node_round(chain)).map_err(|_| Refusal::NotInForce)?;
        match in_force(chain, &link.validator, round, &link.key) {
            Some(active) => Ok(Link {
                round,
                active,
                ..link.clone()
            }),
            None => Err(Refusal::NotInForce),
        }
    }
}

/// How a link was attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attached {
    /// The link was attached before on this session, or the session is no longer open.
    Known,
    /// A link no session held.
    New,
    /// A newer session of the key replaced the one held.
    Replaced(IpAddr),
    /// A session that opened after this one holds the key's link: this one is on its way out and
    /// takes nothing back.
    Superseded,
}

/// One attached link.
#[derive(Debug)]
struct Entry {
    link: Link,
    session: SessionId,
    ip: IpAddr,
    /// The round the link was last asked to attest.
    asked: Option<u32>,
    /// The start of the rate window and the requests counted in it.
    window: (i64, u32),
}

#[derive(Debug, Default)]
struct State {
    /// The sockets that are open, each with its place in the order the server reported them open,
    /// which is the order their handshakes finished.
    open: HashMap<SessionId, u64>,
    /// The protocol version and the next activation that each open socket's peer stated in the
    /// hello it was accepted with.
    hellos: HashMap<SessionId, (u16, Option<(u32, u16)>)>,
    /// The places given so far.
    opened: u64,
    /// The attached links in the order they were attached; at most one per key.
    links: Vec<Entry>,
}

/// The forger links attached to this relay: one per consensus key, each with the round it was last
/// asked to attest and its count of requests in the current second.
#[derive(Debug, Default)]
pub struct Links {
    state: Mutex<State>,
}

/// The window of the per-link request count, in milliseconds.
const WINDOW_MS: i64 = 1_000;

impl Links {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The socket of `session` opened.
    pub fn opened(&self, session: SessionId) {
        let mut state = self.lock();
        state.opened = state.opened.saturating_add(1);
        let place = state.opened;
        state.open.insert(session, place);
    }

    /// The socket of `session` closed: its link, if it held one, is gone.
    pub fn closed(&self, session: SessionId) {
        let mut state = self.lock();
        state.open.remove(&session);
        state.hellos.remove(&session);
        state.links.retain(|entry| entry.session != session);
    }

    /// The hello of the peer on `session` was accepted.
    pub fn helloed(&self, session: SessionId, hello: &Hello) {
        let stated = (hello.protocol_version, hello.next);
        self.lock().hellos.insert(session, stated);
    }

    /// Whether the peer on `session` states the protocol version `own` at `height`: true when no
    /// hello was accepted on it (a server that judges none).
    pub fn states(&self, session: SessionId, height: u32, own: u16) -> bool {
        (self.lock().hellos.get(&session))
            .is_none_or(|(now, next)| version_at(*now, *next, height) == own)
    }

    /// Attach `link` to the open socket of `session` from `ip`. A newer session of the same key
    /// replaces the older one's link (the server has ended the older session by then), and an
    /// older one takes nothing back; a socket that has closed attaches nothing.
    pub fn attach(&self, link: &Link, session: SessionId, ip: IpAddr) -> Attached {
        let mut state = self.lock();
        let Some(place) = state.open.get(&session).copied() else {
            return Attached::Known;
        };
        let place_of = |held: SessionId| state.open.get(&held).copied().unwrap_or_default();
        let held_place = (state.links.iter())
            .find(|held| held.link.node_id == link.node_id)
            .map(|held| place_of(held.session));
        if held_place.is_some_and(|held| held > place) {
            return Attached::Superseded;
        }
        let entry = Entry {
            link: link.clone(),
            session,
            ip,
            asked: None,
            window: (0, 0),
        };
        match state
            .links
            .iter_mut()
            .find(|held| held.link.node_id == link.node_id)
        {
            Some(held) if held.session == session => {
                held.link = link.clone();
                Attached::Known
            }
            Some(held) => {
                let older = held.ip;
                *held = entry;
                Attached::Replaced(older)
            }
            None => {
                state.links.push(entry);
                Attached::New
            }
        }
    }

    /// Whether `session` holds the link of the key `id`.
    pub fn holds(&self, id: NodeId, session: SessionId) -> bool {
        let state = self.lock();
        let found = state.links.iter().find(|entry| entry.link.node_id == id);
        found.is_some_and(|entry| entry.session == session)
    }

    /// The link `session` holds, when its key is `id`.
    pub fn link_of(&self, id: NodeId, session: SessionId) -> Option<Link> {
        let state = self.lock();
        let found = state.links.iter().find(|entry| entry.link.node_id == id);
        found.filter(|entry| entry.session == session)?;
        found.map(|entry| entry.link.clone())
    }

    /// Mark the link of `id` on `session` as asked to attest `round`, once: false when it was
    /// already asked for that round or the session no longer holds the link.
    pub fn ask(&self, id: NodeId, session: SessionId, round: u32) -> bool {
        let mut state = self.lock();
        let held = (state.links.iter_mut())
            .find(|entry| entry.link.node_id == id && entry.session == session);
        match held {
            Some(entry) if entry.asked != Some(round) => {
                entry.asked = Some(round);
                true
            }
            _ => false,
        }
    }

    /// Count a request on the link of `id` held by `session` at `now_ms`: false when the link has
    /// made more than `limit` requests in the current second.
    pub fn count(&self, id: NodeId, session: SessionId, limit: u32, now_ms: i64) -> bool {
        let mut state = self.lock();
        let Some(entry) = (state.links.iter_mut())
            .find(|entry| entry.link.node_id == id && entry.session == session)
        else {
            return true;
        };
        let (start, used) = entry.window;
        let (start, used) = match now_ms.checked_sub(start) {
            Some(age) if (0..WINDOW_MS).contains(&age) => (start, used),
            _ => (now_ms, 0),
        };
        entry.window = (start, used.saturating_add(1));
        used < limit
    }

    /// The links attached, in the order they were attached.
    pub fn attached(&self) -> Vec<Link> {
        (self.lock().links.iter())
            .map(|entry| entry.link.clone())
            .collect()
    }

    /// Whether any link is attached.
    pub fn is_empty(&self) -> bool {
        self.lock().links.is_empty()
    }
}
