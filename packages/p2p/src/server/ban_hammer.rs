//! The ban hammer: the bans by address, by node id and by subnet, and one session per node id.
//!
//! A ban is kept on up to three keys. The address is the key of every ban there is. The node id
//! is the key of the peer that proved, in its TLS handshake, that it holds a node key: whatever
//! bans the address of such a connection also bans its node id, for as long, so that a peer that
//! changes address keeps the ban. The subnet (a /24, or a /64 of IPv6: [`subnet_of`]) is banned
//! when the scores of its addresses together cross the subnet line (see [`crate::scoring`]), and a
//! ban of an IPv6 address is a ban of its /64, whose addresses cost their holder nothing. A
//! connection from a banned address or subnet is refused at accept time, before any TLS work; one
//! whose node id is banned is refused as soon as its handshake has shown the id, before the HTTP
//! upgrade (a TLS 1.3 server signs before it learns who the client is, so an id cannot be refused
//! earlier). The forger's addresses are never banned, in any of the three ways.
//!
//! A banned address's new connection is destroyed until `banSeconds` pass. A node id has one
//! session: when a connection has finished its handshake, TLS and the WebSocket upgrade, and
//! another open session holds the id its TLS handshake proved, the newer session replaces the
//! older, which the server destroys ([`BanHammer::took_over`]); the replaced session's close bans
//! nobody. A connection that has not finished its handshake holds no id and evicts nothing, so a
//! process at a forger's address cannot push the forger's links off a relay, nor a half-open
//! connection of a key push off its working session; a connection that proved no key (a `ws://`
//! socket of a test) is outside the rule. The addresses are not a key of the rule: several ids may
//! hold sessions from one address, within the caps of [`super::caps`]. When a socket closes and
//! its address is not banned, a termination reason bans it with that reason; after the sync plus
//! 60 s, a socket that
//! opened a WebSocket but made no endpoint request (no public route passed the checks before its
//! payload was read) bans "Did not make an endpoint request", and one that never completed the
//! handshake bans "Failed to complete websocket handshake". Every refusal below 499 bans with its
//! message. The forger's addresses are never banned, and nothing is with `banSeconds` 0. The first
//! ban of an address logs `Banning <ip> for <duration>. Reason: <reason>` at debug; a ban of an
//! address in the list, even one whose time has passed, renews it without a line.
//!
//! An expired ban leaves the list when the address connects again, as in the reference, and, where
//! the reference keeps it for good, when a new ban takes the list past [`SWEEP_AT`] entries (or
//! twice its size after the last sweep): then every expired ban leaves, so that addresses banned
//! once and never seen again cannot grow the list without a bound.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::seams::SessionId;
use super::session::SessionEnd;
use crate::scoring::{Crossed, NodeKey, Offence, Sanction, Scoring, Source, subnet_of};

/// How long after the node's first sync the socket-close bans apply.
pub const SYNC_GRACE_MS: i64 = 60_000;
/// The size of the ban list past which a new ban drops the expired ones.
pub const SWEEP_AT: usize = 10_000;

/// The bans and the sockets by address.
#[derive(Debug)]
pub struct BanHammer {
    ban_seconds: u32,
    ban_ms: i64,
    remote_access: Vec<IpAddr>,
    scoring: Arc<Scoring>,
    state: Mutex<State>,
}

/// A list of bans on one kind of key: when each key was last banned, and the reason it was first
/// banned with.
#[derive(Debug)]
struct Bans<K> {
    bans: HashMap<K, (i64, String)>,
    /// The size of the list at which a new ban sweeps it (0 for [`SWEEP_AT`]).
    sweep_at: usize,
}

impl<K> Default for Bans<K> {
    fn default() -> Bans<K> {
        Bans {
            bans: HashMap::new(),
            sweep_at: 0,
        }
    }
}

impl<K: Eq + Hash + Copy> Bans<K> {
    /// Whether `key` is banned at `now_ms`; a ban whose time has passed is lifted.
    fn is_banned(&mut self, key: K, now_ms: i64, ban_ms: i64) -> bool {
        let Some((since, _)) = self.bans.get(&key) else {
            return false;
        };
        if now_ms.saturating_sub(*since) >= ban_ms {
            self.bans.remove(&key);
            return false;
        }
        true
    }

    /// Ban `key` from `now_ms`; whether it is a first ban (not in the list, even expired). The
    /// first reason is kept.
    fn ban(&mut self, key: K, reason: &str, now_ms: i64, ban_ms: i64) -> bool {
        let kept = self.bans.get(&key).map(|(_, first)| first.clone());
        let first = kept.is_none();
        self.bans
            .insert(key, (now_ms, kept.unwrap_or_else(|| reason.to_owned())));
        if self.bans.len() > self.sweep_at.max(SWEEP_AT) {
            (self.bans).retain(|_, (since, _)| now_ms.saturating_sub(*since) < ban_ms);
            self.sweep_at = self.bans.len().saturating_mul(2);
        }
        first
    }

    fn reason(&self, key: K) -> Option<String> {
        self.bans.get(&key).map(|(_, reason)| reason.clone())
    }
}

#[derive(Debug, Default)]
struct State {
    addresses: Bans<IpAddr>,
    nodes: Bans<NodeKey>,
    subnets: Bans<IpAddr>,
    /// Each address's sockets, and whether each made an endpoint request.
    sockets: HashMap<IpAddr, Vec<(SessionId, bool)>>,
    /// The sessions whose socket is open.
    open: HashSet<SessionId>,
    /// The node id each open socket's handshake verified.
    identified: HashMap<SessionId, NodeKey>,
    /// The session that holds each node id.
    holders: HashMap<NodeKey, SessionId>,
    /// The sessions whose end is a refusal that was scored when it was given: their close bans
    /// nobody again.
    refused: HashSet<SessionId>,
}

impl BanHammer {
    /// A ban hammer banning for `ban_seconds`, never banning `remote_access`.
    pub fn new(ban_seconds: u32, remote_access: Vec<IpAddr>) -> BanHammer {
        BanHammer::with_scoring(ban_seconds, remote_access, Arc::default())
    }

    /// [`BanHammer::new`], scoring the offences of [`BanHammer::offend`] on `scoring`: the board
    /// the controllers score the failures of posted transactions on, so that a source's offences
    /// of every kind add up.
    pub fn with_scoring(
        ban_seconds: u32,
        remote_access: Vec<IpAddr>,
        scoring: Arc<Scoring>,
    ) -> BanHammer {
        let ban_ms = i64::from(ban_seconds).saturating_mul(1_000);
        let state = Mutex::default();
        BanHammer {
            ban_seconds,
            ban_ms,
            remote_access,
            scoring,
            state,
        }
    }

    /// The scores the offences are kept on.
    pub fn scoring(&self) -> &Arc<Scoring> {
        &self.scoring
    }

    /// Score `offence` of `source` at `now_ms`, against its address, its node id where its
    /// handshake proved one, and its subnet, and ban the keys that crossed their lines (see
    /// [`BanHammer::ban_crossed`]) with `reason` as the ban's. An offence the reference bans at once ([`Offence::Refused`],
    /// [`Offence::RateLimited`]) bans at once when the rules do not enforce, and is scored all the
    /// same. The forger's addresses are neither scored nor banned.
    pub fn offend(&self, source: &Source, offence: Offence, reason: &str, now_ms: i64) -> Sanction {
        if self.remote_access.contains(&source.ip) {
            return Sanction::None;
        }
        let crossed = self.scoring.offend(source, offence, now_ms);
        if !self.banning(source.ip) {
            return Sanction::None;
        }
        let at_once = !self.scoring.enforcing() && offence.banned_by_the_reference();
        if at_once {
            // The reference's ban: the address, and the node id its handshake proved.
            self.ban_with(source.ip, source.node_id, reason, now_ms);
            return Sanction::Ban;
        }
        if !crossed.any() {
            return Sanction::None;
        }
        self.ban_crossed(source, crossed, reason, now_ms);
        Sanction::Ban
    }

    /// Ban the keys of `source` that `crossed` names, each for its own score: its address, its
    /// node id (where its handshake proved one) and its subnet. A key under its line is not
    /// banned for the others' crossing. The forger's addresses are never banned.
    pub fn ban_crossed(&self, source: &Source, crossed: Crossed, reason: &str, now_ms: i64) {
        if !self.banning(source.ip) {
            return;
        }
        if crossed.address {
            self.ban(source.ip, reason, now_ms);
        }
        if let Some(id) = source.node_id.filter(|_| crossed.node) {
            self.ban_node_id(id, reason, now_ms);
        }
        if crossed.subnet {
            self.ban_subnet(source.ip, reason, now_ms);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a connection from `ip` is refused at accept time at `now_ms`: its address is
    /// banned, or so is its subnet. A ban whose time has passed is lifted. The forger's addresses
    /// are never refused.
    pub fn is_banned(&self, ip: IpAddr, now_ms: i64) -> bool {
        if self.remote_access.contains(&ip) {
            return false;
        }
        let mut state = self.state();
        let by_address = state.addresses.is_banned(ip, now_ms, self.ban_ms);
        let by_subnet = state.subnets.is_banned(subnet_of(ip), now_ms, self.ban_ms);
        by_address || by_subnet
    }

    /// Whether the node `id` is banned at `now_ms`; a ban whose time has passed is lifted.
    pub fn node_banned(&self, id: NodeKey, now_ms: i64) -> bool {
        self.state().nodes.is_banned(id, now_ms, self.ban_ms)
    }

    fn banning(&self, ip: IpAddr) -> bool {
        self.ban_ms != 0 && !self.remote_access.contains(&ip)
    }

    /// Ban `ip` for `reason` from `now_ms`. The holder of an IPv6 /64 has as many addresses as it
    /// likes, so a ban of one of them is a ban of the whole /64 (an IPv4 address is banned alone).
    pub fn ban(&self, ip: IpAddr, reason: &str, now_ms: i64) {
        if !self.banning(ip) {
            return;
        }
        if ip.to_canonical().is_ipv6() {
            self.ban_subnet(ip, reason, now_ms);
        }
        let first = self.state().addresses.ban(ip, reason, now_ms, self.ban_ms);
        self.announce(first, ip, reason);
    }

    /// The debug line of the first ban of `who`.
    fn announce(&self, first: bool, who: impl std::fmt::Display, reason: &str) {
        if first {
            let duration = format_seconds(self.ban_seconds);
            heartwood_kernel::debug!(
                "Banning {who} for {duration}. Reason: {reason} :oncoming_police_car:"
            );
        }
    }

    /// Ban `ip` for `reason`, and with it the node id its socket `session` verified, if it did.
    pub fn ban_session(&self, ip: IpAddr, session: SessionId, reason: &str, now_ms: i64) {
        let id = self.state().identified.get(&session).copied();
        self.ban_with(ip, id, reason, now_ms);
    }

    fn ban_with(&self, ip: IpAddr, id: Option<NodeKey>, reason: &str, now_ms: i64) {
        self.ban(ip, reason, now_ms);
        if let Some(id) = id.filter(|_| self.banning(ip)) {
            self.ban_node_id(id, reason, now_ms);
        }
    }

    /// Ban the node `id` for `reason` from `now_ms`, whatever its address.
    pub fn ban_node_id(&self, id: NodeKey, reason: &str, now_ms: i64) {
        if self.ban_ms == 0 {
            return;
        }
        let first = self.state().nodes.ban(id, reason, now_ms, self.ban_ms);
        self.announce(first, format!("node id {}", hex_id(id)), reason);
    }

    /// Ban the subnet of `ip` for `reason` from `now_ms`. The forger's addresses stay admitted
    /// whatever their subnet's ban.
    pub fn ban_subnet(&self, ip: IpAddr, reason: &str, now_ms: i64) {
        if self.ban_ms == 0 {
            return;
        }
        let subnet = subnet_of(ip);
        let first = (self.state().subnets).ban(subnet, reason, now_ms, self.ban_ms);
        self.announce(first, format!("the subnet of {subnet}"), reason);
    }

    /// The reason `ip` was first banned with, while its ban is listed; the reason its subnet was
    /// banned with when the address itself is not listed.
    pub fn reason(&self, ip: IpAddr) -> Option<String> {
        let state = self.state();
        (state.addresses.reason(ip)).or_else(|| state.subnets.reason(subnet_of(ip)))
    }

    /// The reason the node `id` was first banned with, while its ban is listed.
    pub fn node_reason(&self, id: NodeKey) -> Option<String> {
        self.state().nodes.reason(id)
    }

    /// The TLS handshake of the socket of `session` verified the node key `id`: bans of the
    /// session reach the id from now on. The session holds nothing yet ([`BanHammer::took_over`]).
    pub fn identified(&self, session: SessionId, id: NodeKey) {
        self.state().identified.insert(session, id);
    }

    /// The socket of `session` finished its handshake: it holds the node id its TLS handshake
    /// verified from now on (none if it verified none). Another open session that held the id is
    /// replaced and named, for the server to destroy (one session per node id; a forger link's id
    /// is the id of its consensus key); the close of a replaced session bans nobody. Taking over
    /// again, or an id nobody held, replaces nothing.
    pub fn took_over(&self, session: SessionId) -> Option<SessionId> {
        let mut state = self.state();
        let id = state.identified.get(&session).copied()?;
        let older = state
            .holders
            .insert(id, session)
            .filter(|older| *older != session)?;
        state.refused.insert(older);
        Some(older)
    }

    /// Whether a newer session has taken over the node id of `session`.
    pub fn replaced(&self, session: SessionId) -> bool {
        let state = self.state();
        let holder = state
            .identified
            .get(&session)
            .and_then(|id| state.holders.get(id));
        holder.is_some_and(|holder| *holder != session)
    }

    /// The node id the socket of `session` verified, if it did.
    pub fn node_of(&self, session: SessionId) -> Option<NodeKey> {
        self.state().identified.get(&session).copied()
    }

    /// The socket of `session` from `ip` opened. Nothing is evicted: the address is no key of the
    /// session rule (see [`BanHammer::took_over`]).
    pub fn opened(&self, ip: IpAddr, session: SessionId) {
        let mut state = self.state();
        state.open.insert(session);
        state.sockets.entry(ip).or_default().push((session, false));
    }

    /// The socket of `session` was refused with an answer below 499, which ends it: the refusal
    /// is scored, or banned for, when it is given, and the socket's close adds no ban.
    ///
    /// A refusal given after the socket closed (AwaitBlock runs on past a close) is not listed:
    /// nothing would remove it.
    pub fn refused(&self, session: SessionId) {
        let mut state = self.state();
        if state.open.contains(&session) {
            state.refused.insert(session);
        }
    }

    /// How many sessions are listed as refused, for the tests of the bookkeeping.
    pub fn refused_len(&self) -> usize {
        self.state().refused.len()
    }

    /// The socket of `session` from `ip` made an endpoint request. A socket that has closed
    /// already is not listed again (the reference lists it anew, and never removes it).
    pub fn established(&self, ip: IpAddr, session: SessionId) {
        let mut state = self.state();
        let sockets = state.sockets.get_mut(&ip).into_iter().flatten();
        if let Some((_, established)) = sockets.into_iter().find(|(other, _)| *other == session) {
            *established = true;
        }
    }

    /// The socket of `session` from `ip` closed with `end` at `now_ms`; `first_synced_ms` is when
    /// the node first reported itself synced, if it has.
    pub fn closed(
        &self,
        ip: IpAddr,
        session: SessionId,
        end: &SessionEnd,
        now_ms: i64,
        first_synced_ms: Option<i64>,
    ) {
        let (known, established, banned, id) = {
            let mut state = self.state();
            state.open.remove(&session);
            let refused = state.refused.remove(&session);
            let id = state.identified.remove(&session);
            if let Some(id) = id
                && state.holders.get(&id) == Some(&session)
            {
                state.holders.remove(&id);
            }
            let banned = state.addresses.bans.contains_key(&ip);
            let Some(sockets) = state.sockets.get_mut(&ip) else {
                return;
            };
            let found = sockets.iter().position(|(other, _)| *other == session);
            let established = found.is_some_and(|at| sockets.remove(at).1);
            if sockets.is_empty() {
                state.sockets.remove(&ip);
            }
            (found.is_some(), established, banned || refused, id)
        };
        if !known || banned {
            return;
        }
        let synced =
            first_synced_ms.is_some_and(|synced| now_ms >= synced.saturating_add(SYNC_GRACE_MS));
        let reason = match end {
            SessionEnd::Terminated { reason } => reason.as_str(),
            SessionEnd::Closed if synced && !established => "Did not make an endpoint request",
            SessionEnd::Handshake if synced => "Failed to complete websocket handshake",
            _ => return,
        };
        self.ban_with(ip, id, reason, now_ms);
    }
}

/// A node id as the logs write it: 64 lowercase hexadecimal digits.
fn hex_id(id: NodeKey) -> String {
    heartwood_primitives::hex::encode(&id)
}

/// A duration as the reference's `formatSeconds` writes it: `10 seconds`, `1 minute`, `1 hour, 2
/// minutes and 3 seconds`.
pub fn format_seconds(seconds: u32) -> String {
    let units = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let mut rest = seconds;
    let mut parts = Vec::new();
    for (size, unit) in units {
        let count = rest.checked_div(size).unwrap_or_default();
        rest = rest.checked_rem(size).unwrap_or_default();
        if count > 0 {
            parts.push(format!(
                "{count} {unit}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    match parts.split_last() {
        Some((last, first)) if !first.is_empty() => format!("{} and {last}", first.join(", ")),
        _ => parts.concat(),
    }
}
