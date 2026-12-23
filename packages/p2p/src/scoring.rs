//! The client-side protocol violations: faults that no honest reference peer produces, recorded
//! in the peer's violation window ([`crate::peer::Peer::add_violation`]).
//!
//! A violation counts toward the reference's ignore rule with the infractions, and while a peer
//! has one in its window it is no source of blocks, transactions or peers and is not accepted
//! again. The reference's own infractions (a cleanse ping still running at its deadline) keep
//! exactly their reference effect.
//!
//! The violations of a peer that is forgotten are kept by the repository for the rest of their
//! window ([`crate::repository::PeerRepository::has_violation`]), so a violating peer is not
//! accepted again as soon as discovery names it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use heartwood_kernel::line_limit::LineLimit;
use heartwood_p2p_wire::errors::DecodeError;

use crate::errors::{ProtocolError, SessionError};
use crate::peer::SharedPeer;
use crate::repository::PeerRepository;

/// A protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// A reply that the route's codec refused.
    ReplyDecode,
    /// A reply that failed the route's reply schema.
    ReplySchema,
    /// A nes protocol error: a response to an id never sent or answered already, a text frame, a
    /// frame that does not parse, a message of an unknown type, a WebSocket control frame, or a
    /// hello in answer to a request.
    Protocol,
    /// A getCommonBlocks reply naming a block we did not ask for, or at another height.
    BogusCommonBlock,
    /// A block of a fetched fork segment that fails its height, linkage, producer or witness check,
    /// or whose body does not frame with its header while the head (the header and the witness)
    /// verifies against the scheduled producer: a signed head with bytes that do not fit it is
    /// the serving peer's fault. A body that does not frame under a head that does not verify
    /// scores nothing.
    ForkBlock,
    /// A downloaded block that fails decoding, or a verification rule other than the timestamp.
    DownloadedBlock,
    /// A pool reply holding a transaction larger than any milestone's `block.maxTransactionBytes`.
    OversizedTransaction,
    /// A pool reply holding a transaction that this node's pool refused for a failure that counts
    /// against whoever sent it (a witness or a proof that did not verify).
    BadTransaction,
    /// A request to this node's server that the route's codec refused.
    RequestDecode,
    /// A page of a candidate branch with a bad object: a body that does not belong to its header,
    /// or a block signature that does not verify (`docs/finality.md` section 7, Bad objects).
    CandidateObject,
    /// A candidate branch whose authenticated header breaks a rule of the chain on its own prefix.
    CandidateBranch,
}

impl Violation {
    /// The violation a failed request shows, if any: every nes protocol error but those an
    /// honest server can cause, and a hello in answer to a request; nothing for the other session
    /// errors (timeouts, disconnects, server errors). An honest server can go quiet (a heartbeat
    /// timeout), answer after our timeout (a late response), and have its pings arrive together
    /// after a stall (a ping flood); the connection still ends as the reference's does.
    pub fn of_session(error: &SessionError) -> Option<Violation> {
        match error {
            SessionError::Protocol(
                ProtocolError::HeartbeatTimeout
                | ProtocolError::LateResponse
                | ProtocolError::PingFlood,
            ) => None,
            SessionError::Protocol(_) | SessionError::NoPayload => Some(Violation::Protocol),
            _ => None,
        }
    }

    /// The violation of a reply the codec refused: an amount beyond 128 bits is a schema
    /// violation (the reference refuses it at its reply schema), every other refusal a decode
    /// violation.
    pub fn of_decode(error: DecodeError) -> Violation {
        match error {
            DecodeError::AmountTooWide => Violation::ReplySchema,
            _ => Violation::ReplyDecode,
        }
    }
}

/// Record `violation` against `peer` at `now_ms`.
pub fn record(peer: &SharedPeer, violation: Violation, now_ms: i64) {
    peer.with(|peer| peer.add_violation(now_ms));
    log(peer.ip(), violation);
}

/// Record `violation` of `ip`, an address that is no peer, in `repository` at `now_ms`.
pub fn record_address(repository: &PeerRepository, ip: IpAddr, violation: Violation, now_ms: i64) {
    repository.note_violation(ip, now_ms);
    log(ip, violation);
}

fn log(ip: IpAddr, violation: Violation) {
    heartwood_kernel::debug!("Protocol violation by peer {ip}: {violation:?} :warning:");
}

/// What a source can do that the server scores instead of banning at once: a failure that a
/// transaction's witness or proof adds, an answer below 499 (a refusal), a request over
/// the rate limit, and a connection the node closes after its handshake because of who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offence {
    /// A witness or a proof of possession of a transaction that did not verify, where the failure
    /// is attributable to the sender of the request: the transaction's nonce was the sender's
    /// next, and the pool held no pending key change for the sender (the pool applies the rule and
    /// names the failure in the answer to the post).
    InvalidSignature,
    /// An answer below 499 that ended the socket and that the reference's ban hammer bans for: a
    /// body the route refuses, an internal route asked by a stranger, an unknown path, a version
    /// the gate refuses. A 500 never bans in either implementation and is not scored.
    Refused,
    /// A request over a rate limit (answered 429), which the reference bans for like any answer
    /// below 499.
    RateLimited,
    /// A connection closed after its handshake because of who it is: a key a private relay does
    /// not admit (the server scores that one itself). The hello and the validator check call
    /// [`crate::server::ban_hammer::BanHammer::offend`] with it where they refuse.
    HandshakeRefused,
}

impl Offence {
    /// Whether the reference bans the source at once for this offence: the answers below 499 and
    /// what follows them. With scoring off the server keeps that behaviour, and records the score.
    pub fn banned_by_the_reference(self) -> bool {
        match self {
            Offence::Refused | Offence::RateLimited => true,
            Offence::InvalidSignature | Offence::HandshakeRefused => false,
        }
    }
}

/// The weights of the scores and the line a score crosses to ban: a ban at 100, 20 points of decay
/// a minute, a weight of 10 for an invalid signature or a request over the rate limit, and 25 for
/// a refusal or a failed handshake check, so that a peer that errs once or twice keeps its place
/// (no honest peer reaches half the line) and one that floods is banned within seconds. The
/// weights are provisional: the measurement that was to freeze them did not run before this
/// stage. The rules enforce by default; with `enforce` off the board only records, and the
/// answers below 499 ban at once as the reference's do.
///
/// The same weights score three keys of a source: its address (an IPv6 address by its /64), its
/// node id where its handshake verified a key, and its subnet ([`subnet_of`]). The address and
/// the node id have the line `ban_at`. A subnet scores the offences of the addresses in it that
/// are not yet banned (an address that crosses its own line leaves the subnet's score), against a
/// line and a decay five times as large, so that one abusive address never takes its neighbours
/// with it, and many addresses of a block each below their own line together do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoreRules {
    /// Whether crossing a line bans.
    pub enforce: bool,
    /// The score at which an address or a node id is banned.
    pub ban_at: u32,
    /// How many points a score loses a minute.
    pub decay_per_minute: u32,
    /// The weight of one [`Offence::InvalidSignature`].
    pub invalid_signature: u32,
    /// The weight of one [`Offence::Refused`].
    pub refused: u32,
    /// The weight of one [`Offence::RateLimited`].
    pub rate_limited: u32,
    /// The weight of one [`Offence::HandshakeRefused`].
    pub handshake_refused: u32,
    /// The score at which a subnet is banned.
    pub subnet_ban_at: u32,
    /// How many points a subnet's score loses a minute.
    pub subnet_decay_per_minute: u32,
}

impl Default for ScoreRules {
    fn default() -> ScoreRules {
        ScoreRules {
            enforce: true,
            ban_at: 100,
            decay_per_minute: 20,
            invalid_signature: 10,
            refused: 25,
            rate_limited: 10,
            handshake_refused: 25,
            subnet_ban_at: 500,
            subnet_decay_per_minute: 100,
        }
    }
}

/// What a score asks of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sanction {
    /// Nothing.
    None,
    /// Ban the source, for as long as the server bans (`banSeconds`: the ban path is the
    /// server's, and the scores do not set a length of their own).
    Ban,
}

/// The id of a node key, as the server keeps it (see `tls::NodeId`).
pub type NodeKey = [u8; 32];

/// The block of addresses a subnet is scored and banned as: the /24 of an IPv4 address (an
/// IPv4-mapped IPv6 address as its IPv4 address) and the /64 of an IPv6 address, the smallest
/// block one subscriber holds, since an address of a /64 costs its holder nothing. The block is
/// named by its first address.
pub fn subnet_of(ip: IpAddr) -> IpAddr {
    crate::utils::subnet::prefix(ip, 4)
}

/// The address an offence is scored against on the address line: an IPv4 address as it is, an
/// IPv6 address as its /64, as the handshake and request limits and the bans count it, since an
/// address of a /64 costs its holder nothing.
fn address_of(ip: IpAddr) -> IpAddr {
    crate::server::handshake_limit::source(ip)
}

/// Who an offence is scored against: the address it came from and, where the handshake of its
/// connection verified a key, the node id of that key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// The source address.
    pub ip: IpAddr,
    /// The id of the key the source proved to hold, if the connection verified one.
    pub node_id: Option<NodeKey>,
}

impl Source {
    /// A source at `ip` that proved no key.
    pub fn address(ip: IpAddr) -> Source {
        Source { ip, node_id: None }
    }
}

/// Which of a source's keys an offence took over its line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crossed {
    /// The source address.
    pub address: bool,
    /// The node id.
    pub node: bool,
    /// The subnet.
    pub subnet: bool,
}

impl Crossed {
    /// Whether any key crossed its line.
    pub fn any(self) -> bool {
        self.address || self.node || self.subnet
    }
}

/// The most sources whose scores each table of the board keeps; past it, scores that have decayed
/// away go, and a new source that finds no place is scored in a bucket the sources without a place
/// share.
const SCORED_SOURCES: usize = 10_000;

/// Points are kept in thousandths so that decay needs no fractions.
const MILLI: u64 = 1_000;

/// How a table scores: the weight of an offence, the line and the decay.
#[derive(Clone, Copy)]
struct Line {
    ban_at: u32,
    decay_per_minute: u32,
}

impl Line {
    /// A score of `held` thousandths set at `at` ms, after the decay to `now_ms`.
    fn decayed(self, (held, at): (u64, i64), now_ms: i64) -> u64 {
        let elapsed_ms = u64::try_from(now_ms.saturating_sub(at)).unwrap_or(0);
        // A point a minute is 1000 / 60000 thousandths a millisecond.
        let lost = elapsed_ms
            .saturating_mul(u64::from(self.decay_per_minute))
            .saturating_div(60);
        held.saturating_sub(lost)
    }
}

/// The decaying scores of one kind of key. A key has an entry of its own while the table has room;
/// past [`SCORED_SOURCES`] a new key shares a bucket with the others that found no place (the key
/// whose offence crosses the line is the one sanctioned; an honest key that shares the bucket in
/// such a flood can be, if its one failure is the one that crosses).
#[derive(Debug)]
struct Table<K: Ord + Copy> {
    /// For each key: its score in thousandths of a point, and when it was last brought up to date.
    scores: BTreeMap<K, (u64, i64)>,
    /// The score, in the same form, of the keys that found no place.
    overflow: (u64, i64),
}

impl<K: Ord + Copy> Table<K> {
    fn new() -> Table<K> {
        Table {
            scores: BTreeMap::new(),
            overflow: (0, 0),
        }
    }

    /// Add `points` to `key`'s score at `now_ms`, after its decay, and whether it reached the
    /// line. A score that reaches it starts again from nothing.
    fn add(&mut self, key: K, line: Line, points: u32, now_ms: i64) -> bool {
        self.add_crossing(key, line, points, now_ms).is_some()
    }

    /// [`Table::add`], and when the score reached the line, the thousandths `key` held as it did:
    /// its whole score in an entry of its own, the line in the shared bucket (whose score is not
    /// the key's alone).
    fn add_crossing(&mut self, key: K, line: Line, points: u32, now_ms: i64) -> Option<u64> {
        let placed = self.place(key, line, now_ms);
        let held = match placed {
            Place::Own => self.scores.get(&key).copied().unwrap_or((0, now_ms)),
            Place::Shared => self.overflow,
        };
        let kept = line.decayed(held, now_ms);
        let score = kept.saturating_add(u64::from(points).saturating_mul(MILLI));
        let crossed = score >= u64::from(line.ban_at).saturating_mul(MILLI);
        // A score that crosses the line starts again from nothing.
        let stored = if crossed { 0 } else { score };
        match placed {
            Place::Own if crossed => {
                self.scores.remove(&key);
            }
            Place::Own => {
                self.scores.insert(key, (stored, now_ms));
            }
            Place::Shared => self.overflow = (stored, now_ms),
        }
        let line_milli = u64::from(line.ban_at).saturating_mul(MILLI);
        match placed {
            Place::Own => crossed.then_some(score),
            Place::Shared => crossed.then_some(line_milli),
        }
    }

    /// Take `milli` thousandths of a point off `key`'s score, if it has one of its own.
    fn take_off(&mut self, key: K, line: Line, milli: u64, now_ms: i64) {
        if let Some(held) = self.scores.get(&key).copied() {
            let kept = line.decayed(held, now_ms);
            let kept = kept.saturating_sub(milli);
            match kept {
                0 => self.scores.remove(&key),
                _ => self.scores.insert(key, (kept, now_ms)),
            };
        }
    }

    /// Where the score of `key` is kept: its own entry, which it has or finds room for (after
    /// the scores that have decayed away are dropped), or the shared bucket.
    fn place(&mut self, key: K, line: Line, now_ms: i64) -> Place {
        if self.scores.contains_key(&key) || self.scores.len() < SCORED_SOURCES {
            return Place::Own;
        }
        self.scores
            .retain(|_, held| line.decayed(*held, now_ms) > 0);
        match self.scores.len() < SCORED_SOURCES {
            true => Place::Own,
            false => Place::Shared,
        }
    }

    /// The score of `key` at `now_ms`, in whole points, after its decay.
    fn score(&self, key: K, line: Line, now_ms: i64) -> u32 {
        let held = self.scores.get(&key).copied().unwrap_or((0, now_ms));
        let kept = line.decayed(held, now_ms);
        u32::try_from(kept.saturating_div(MILLI)).unwrap_or(u32::MAX)
    }
}

/// Where a key's score is kept.
#[derive(Clone, Copy)]
enum Place {
    /// An entry of its own.
    Own,
    /// The bucket the keys without a place share.
    Shared,
}

/// The decaying scores of the sources, by address, by node id and by subnet.
#[derive(Debug)]
pub struct ScoreBoard {
    rules: ScoreRules,
    addresses: Table<IpAddr>,
    nodes: Table<NodeKey>,
    subnets: Table<IpAddr>,
    /// The bans the board would have asked for without `enforce`, by address, node id and subnet.
    would_ban: [u64; 3],
}

impl ScoreBoard {
    /// A board that scores by `rules`.
    pub fn new(rules: ScoreRules) -> ScoreBoard {
        ScoreBoard {
            rules,
            addresses: Table::new(),
            nodes: Table::new(),
            subnets: Table::new(),
            would_ban: [0; 3],
        }
    }

    /// The rules.
    pub fn rules(&self) -> &ScoreRules {
        &self.rules
    }

    fn line(&self) -> Line {
        let rules = &self.rules;
        Line {
            ban_at: rules.ban_at,
            decay_per_minute: rules.decay_per_minute,
        }
    }

    fn subnet_line(&self) -> Line {
        let rules = &self.rules;
        Line {
            ban_at: rules.subnet_ban_at,
            decay_per_minute: rules.subnet_decay_per_minute,
        }
    }

    fn weight(&self, offence: Offence) -> u32 {
        match offence {
            Offence::InvalidSignature => self.rules.invalid_signature,
            Offence::Refused => self.rules.refused,
            Offence::RateLimited => self.rules.rate_limited,
            Offence::HandshakeRefused => self.rules.handshake_refused,
        }
    }

    /// Score `offence` of `source` against all its keys at `now_ms`: its address, its node id if
    /// it has one, and its subnet. The subnet takes the points only while the address is under its
    /// own line: an address that crosses it is banned for that and leaves the subnet's score.
    pub fn offend_from(&mut self, source: &Source, offence: Offence, now_ms: i64) -> Crossed {
        let (line, subnet_line) = (self.line(), self.subnet_line());
        let weight = self.weight(offence);
        let subnet = subnet_of(source.ip);
        let address = address_of(source.ip);
        let by_address = self.addresses.add_crossing(address, line, weight, now_ms);
        let by_node = match source.node_id {
            Some(id) => self.nodes.add(id, line, weight, now_ms),
            None => false,
        };
        let by_subnet = match by_address {
            // The address is banned for its own score: its earlier points leave the block's, and
            // the offence that took it over its line is not added to the block's.
            Some(score) => {
                let earlier = score.saturating_sub(u64::from(weight).saturating_mul(MILLI));
                self.subnets.take_off(subnet, subnet_line, earlier, now_ms);
                false
            }
            None => self.subnets.add(subnet, subnet_line, weight, now_ms),
        };
        Crossed {
            address: self.counted(0, by_address.is_some()),
            node: self.counted(1, by_node),
            subnet: self.counted(2, by_subnet),
        }
    }

    /// Count a crossing of the line of kind `kind`; whether it is asked for (`enforce`).
    fn counted(&mut self, kind: usize, crossed: bool) -> bool {
        if crossed && let Some(count) = self.would_ban.get_mut(kind) {
            *count = count.saturating_add(1);
        }
        crossed && self.rules.enforce
    }

    /// The score of the address `source` at `now_ms`, in whole points, after its decay.
    pub fn score(&self, source: IpAddr, now_ms: i64) -> u32 {
        self.addresses
            .score(address_of(source), self.line(), now_ms)
    }

    /// The score of the node `id` at `now_ms`, in whole points.
    pub fn node_score(&self, id: NodeKey, now_ms: i64) -> u32 {
        self.nodes.score(id, self.line(), now_ms)
    }

    /// The score of the subnet of `ip` at `now_ms`, in whole points.
    pub fn subnet_score(&self, ip: IpAddr, now_ms: i64) -> u32 {
        self.subnets
            .score(subnet_of(ip), self.subnet_line(), now_ms)
    }

    /// How many times an address's score reached the ban line since the board began.
    pub fn would_have_banned(&self) -> u64 {
        self.would_ban.first().copied().unwrap_or_default()
    }

    /// How many times a node id's score reached the ban line.
    pub fn would_have_banned_node(&self) -> u64 {
        self.would_ban.get(1).copied().unwrap_or_default()
    }

    /// How many times a subnet's score reached its ban line.
    pub fn would_have_banned_subnet(&self) -> u64 {
        self.would_ban.get(2).copied().unwrap_or_default()
    }

    /// How many addresses are scored.
    pub fn len(&self) -> usize {
        self.addresses.scores.len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.addresses.scores.is_empty()
    }
}

/// The server's scoring of what a request's transactions did: the board, and the limit on the
/// failure lines it writes (one a second for each source, which names how many went without).
#[derive(Debug)]
pub struct Scoring {
    board: Mutex<ScoreBoard>,
    lines: Mutex<LineLimit<IpAddr>>,
    /// The failure lines written.
    written: AtomicU64,
}

impl Default for Scoring {
    fn default() -> Scoring {
        Scoring::new(ScoreRules::default())
    }
}

impl Scoring {
    /// Scoring by `rules`.
    pub fn new(rules: ScoreRules) -> Scoring {
        Scoring {
            board: Mutex::new(ScoreBoard::new(rules)),
            lines: Mutex::new(LineLimit::new(SCORED_SOURCES)),
            written: AtomicU64::new(0),
        }
    }

    fn board(&self) -> MutexGuard<'_, ScoreBoard> {
        self.board.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Score the failures of the transactions `source` posted at `now_ms`: `failures` are the lines
    /// the pool wrote for them. Each is one [`Offence::InvalidSignature`] against all the keys of
    /// `source`: its address, its node id where it has one, and its subnet; the first line of each
    /// second is logged, naming how many went without one. Which keys crossed their lines at any
    /// of the failures.
    pub fn transactions_failed_from(
        &self,
        source: &Source,
        failures: &[String],
        now_ms: i64,
    ) -> Crossed {
        let mut crossed = Crossed::default();
        for line in failures {
            self.write(source.ip, line, now_ms);
            let now = self
                .board()
                .offend_from(source, Offence::InvalidSignature, now_ms);
            crossed.address |= now.address;
            crossed.node |= now.node;
            crossed.subnet |= now.subnet;
        }
        crossed
    }

    /// Score `offence` of `source` against all its keys at `now_ms`; which keys crossed their
    /// lines (none unless the rules enforce).
    pub fn offend(&self, source: &Source, offence: Offence, now_ms: i64) -> Crossed {
        self.board().offend_from(source, offence, now_ms)
    }

    /// Whether the rules enforce: a score that crosses its line bans. Off, the board records only.
    pub fn enforcing(&self) -> bool {
        self.board().rules().enforce
    }

    /// The failure line, if the source's second has none yet.
    fn write(&self, source: IpAddr, line: &str, now_ms: i64) {
        let held =
            (self.lines.lock().unwrap_or_else(PoisonError::into_inner)).admit(&source, now_ms);
        if let Some(held) = held {
            self.written.fetch_add(1, Ordering::Relaxed);
            match held {
                0 => heartwood_kernel::warning!("{line} (from {source})"),
                held => heartwood_kernel::warning!(
                    "{line} (from {source}; {held} more failures from it in the last second)"
                ),
            }
        }
    }

    /// The score of the address `source` now, in whole points.
    pub fn score(&self, source: IpAddr, now_ms: i64) -> u32 {
        self.board().score(source, now_ms)
    }

    /// The score of the node `id` now, in whole points.
    pub fn node_score(&self, id: NodeKey, now_ms: i64) -> u32 {
        self.board().node_score(id, now_ms)
    }

    /// The score of the subnet of `ip` now, in whole points.
    pub fn subnet_score(&self, ip: IpAddr, now_ms: i64) -> u32 {
        self.board().subnet_score(ip, now_ms)
    }

    /// How many failure lines were written (at most one a second for each source).
    pub fn lines_written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// How many times an address's score reached the ban line, banned or not.
    pub fn would_have_banned(&self) -> u64 {
        self.board().would_have_banned()
    }

    /// How many times a node id's score did.
    pub fn would_have_banned_node(&self) -> u64 {
        self.board().would_have_banned_node()
    }
}
#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::peer::Peer;

    #[test]
    fn protocol_errors_an_honest_server_can_cause_are_no_violation() {
        let of = |error| Violation::of_session(&SessionError::Protocol(error));
        for error in [
            ProtocolError::HeartbeatTimeout,
            ProtocolError::LateResponse,
            ProtocolError::PingFlood,
        ] {
            assert_eq!(of(error), None);
        }
        for error in [
            ProtocolError::UnknownRequest,
            ProtocolError::TextFrame,
            ProtocolError::UnknownType,
            ProtocolError::ControlFrame,
        ] {
            assert_eq!(of(error), Some(Violation::Protocol));
        }
        assert_eq!(
            Violation::of_session(&SessionError::NoPayload),
            Some(Violation::Protocol)
        );
        for error in [
            SessionError::Timeout,
            SessionError::Disconnect,
            SessionError::Ws("closed".into()),
            SessionError::Server {
                status: 500,
                payload: String::new(),
            },
        ] {
            assert_eq!(Violation::of_session(&error), None);
        }
        assert_eq!(
            Violation::of_decode(DecodeError::AmountTooWide),
            Violation::ReplySchema
        );
        assert_eq!(
            Violation::of_decode(DecodeError::IndexOutOfRange),
            Violation::ReplyDecode
        );
    }

    impl ScoreBoard {
        /// Score `offence` of the address `source` alone at `now_ms`, after its decay. A score that
        /// reaches the ban line starts again from nothing; with `enforce` off the ban is counted and
        /// not asked for. A source that finds no place in a full table is scored in the bucket such
        /// sources share.
        pub fn offend(&mut self, source: IpAddr, offence: Offence, now_ms: i64) -> Sanction {
            let (line, weight) = (self.line(), self.weight(offence));
            let crossed = self.addresses.add(source, line, weight, now_ms);
            match self.counted(0, crossed) {
                true => Sanction::Ban,
                false => Sanction::None,
            }
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn an_invalid_signature_weighs_ten_like_a_429_and_a_peer_that_errs_once_keeps_its_place() {
        let rules = ScoreRules::default();
        assert_eq!((rules.invalid_signature, rules.ban_at), (10, 100));
        let mut board = ScoreBoard::new(ScoreRules {
            enforce: true,
            ..rules
        });
        assert_eq!(
            board.offend(ip(1), Offence::InvalidSignature, 0),
            Sanction::None
        );
        assert_eq!(board.score(ip(1), 0), 10);
        // It decays at 20 points a minute: 3 seconds a point's worth of a tenth of the weight.
        assert_eq!(board.score(ip(1), 30_000), 0);
    }

    #[test]
    fn a_flooding_peer_is_banned_within_its_decay_window_and_a_slow_one_is_not() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        // Failures a tenth of a second apart: the decay of 20 points a minute takes a third of a
        // point between two, so the tenth reaches 99.7 and the eleventh crosses 100.
        let mut banned_at = None;
        for second in 0..60 {
            let sanction = board.offend(ip(2), Offence::InvalidSignature, second * 100);
            if sanction != (Sanction::None) {
                banned_at = Some(second);
                break;
            }
        }
        assert_eq!(banned_at, Some(10), "the eleventh failure bans");
        assert_eq!(
            board.offend(ip(2), Offence::InvalidSignature, 6_000),
            Sanction::None,
            "the score began again after the ban"
        );
        // One failure a minute never reaches the line: the decay of a minute is twice the weight.
        for minute in 0..200 {
            let sanction = board.offend(ip(3), Offence::InvalidSignature, minute * 60_000);
            assert_eq!(sanction, Sanction::None);
        }
        assert!(board.score(ip(3), 199 * 60_000) <= 10);
    }

    #[test]
    fn without_enforcement_the_board_records_and_asks_for_nothing() {
        let mut board = ScoreBoard::new(ScoreRules {
            enforce: false,
            ..ScoreRules::default()
        });
        for n in 0..25 {
            assert_eq!(
                board.offend(ip(4), Offence::InvalidSignature, n),
                Sanction::None
            );
        }
        assert_eq!(board.would_have_banned(), 2);
    }

    #[test]
    fn the_board_keeps_a_bounded_number_of_sources() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        for n in 0..(SCORED_SOURCES + 50) {
            let n = u32::try_from(n).unwrap();
            let source = IpAddr::from(n.to_be_bytes());
            board.offend(source, Offence::InvalidSignature, 0);
        }
        assert_eq!(board.len(), SCORED_SOURCES);
        // Scores that have decayed away make room.
        let fresh = IpAddr::from([9, 9, 9, 9]);
        board.offend(fresh, Offence::InvalidSignature, 10 * 60_000);
        assert!(board.score(fresh, 10 * 60_000) >= 10);
    }

    #[test]
    fn a_source_beyond_the_tables_size_is_still_sanctioned_and_the_ones_in_it_keep_their_scores() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        for n in 0..SCORED_SOURCES {
            let n = u32::try_from(n).unwrap();
            board.offend(IpAddr::from(n.to_be_bytes()), Offence::InvalidSignature, 0);
        }
        assert_eq!(board.len(), SCORED_SOURCES);
        // A flooder the table has no place for: the shared bucket reaches the line at its eleventh
        // failure a tenth of a second apart, and the table does not grow.
        let flooder = IpAddr::from([9, 9, 9, 9]);
        let mut banned_at = None;
        for n in 0..60_i64 {
            if board.offend(flooder, Offence::InvalidSignature, 1_000 + n * 100) != Sanction::None {
                banned_at = Some(n);
                break;
            }
        }
        assert_eq!(banned_at, Some(10), "the eleventh failure is sanctioned");
        assert_eq!(board.len(), SCORED_SOURCES);
        assert_eq!(board.would_have_banned(), 1);
        // And again: the bucket began again from nothing.
        assert_eq!(
            board.offend(flooder, Offence::InvalidSignature, 3_000),
            Sanction::None
        );
        // The sources in the table were not touched by it.
        assert_eq!(board.score(IpAddr::from(0_u32.to_be_bytes()), 0), 10);
        // Without enforcement the same flood is only counted.
        let mut board = ScoreBoard::new(ScoreRules {
            enforce: false,
            ..ScoreRules::default()
        });
        for n in 0..SCORED_SOURCES {
            let n = u32::try_from(n).unwrap();
            board.offend(IpAddr::from(n.to_be_bytes()), Offence::InvalidSignature, 0);
        }
        for n in 0..25 {
            let sanction = board.offend(flooder, Offence::InvalidSignature, 1_000 + n);
            assert_eq!(sanction, Sanction::None);
        }
        assert_eq!(board.would_have_banned(), 2);
    }

    #[test]
    fn the_failure_lines_of_a_flood_are_one_a_second() {
        let scoring = Scoring::default();
        let lines: Vec<String> = (0..300).map(|n| format!("failure {n}")).collect();
        scoring.transactions_failed_from(&Source::address(ip(5)), &lines, 1_000);
        assert_eq!(scoring.lines_written(), 1);
        scoring.transactions_failed_from(&Source::address(ip(5)), &lines, 1_500);
        assert_eq!(scoring.lines_written(), 1);
        scoring.transactions_failed_from(&Source::address(ip(5)), &lines, 2_000);
        assert_eq!(scoring.lines_written(), 2);
        scoring.transactions_failed_from(&Source::address(ip(6)), &lines[..2], 2_000);
        assert_eq!(
            scoring.lines_written(),
            3,
            "another source has its own line"
        );
    }

    #[test]
    fn a_record_lands_in_the_peers_window() {
        let peer = SharedPeer::new(Peer::new(IpAddr::from([192, 0, 2, 1]), 4002));
        record(&peer, Violation::ReplySchema, 5_000);
        assert_eq!(peer.snapshot().violations, [5_000]);
        assert!(peer.with(|peer| peer.has_violation(5_000)));
        assert!(peer.snapshot().infractions.is_empty());
    }

    fn source(ip: IpAddr, node: Option<u8>) -> Source {
        Source {
            ip,
            node_id: node.map(|n| [n; 32]),
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::from([a, b, c, d])
    }

    #[test]
    fn a_subnet_is_a_24_of_ipv4_and_a_64_of_ipv6() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(subnet_of(ip("192.0.2.77")), ip("192.0.2.0"));
        assert_eq!(subnet_of(ip("::ffff:192.0.2.77")), ip("192.0.2.0"));
        assert_ne!(subnet_of(ip("192.0.3.77")), subnet_of(ip("192.0.2.77")));
        let inside = subnet_of(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
        assert_eq!(inside, ip("2001:db8:1:2::"));
        assert_eq!(inside, subnet_of(ip("2001:db8:1:2::1")));
        assert_ne!(inside, subnet_of(ip("2001:db8:1:3::1")));
    }

    #[test]
    fn a_node_that_changes_address_is_banned_by_its_id_and_not_by_any_address() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        // The same key from a new /24 each time: no address, no subnet sees more than 10 points.
        let mut crossed_at = None;
        for n in 0..30_u8 {
            let from = source(v4(10, n, 0, 1), Some(7));
            let crossed = board.offend_from(&from, Offence::InvalidSignature, i64::from(n) * 100);
            if crossed.any() {
                assert_eq!(
                    crossed,
                    Crossed {
                        node: true,
                        ..Crossed::default()
                    }
                );
                crossed_at = Some(n);
                break;
            }
        }
        assert_eq!(
            crossed_at,
            Some(10),
            "the eleventh failure takes the node over its line"
        );
        assert_eq!(board.would_have_banned_node(), 1);
        assert_eq!(board.would_have_banned(), 0);
        assert_eq!(board.node_score([7; 32], 1_000), 0, "the score began again");
        // Another key from an address that already had points keeps its own score.
        assert_eq!(board.node_score([8; 32], 1_000), 0);
    }

    #[test]
    fn a_node_key_that_changes_on_every_connection_is_still_banned_by_its_address() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let mut crossed_at = None;
        for n in 0..30_u8 {
            let from = source(v4(10, 0, 0, 1), Some(n));
            let crossed = board.offend_from(&from, Offence::InvalidSignature, i64::from(n) * 100);
            if crossed.any() {
                assert_eq!(
                    crossed,
                    Crossed {
                        address: true,
                        ..Crossed::default()
                    }
                );
                crossed_at = Some(n);
                break;
            }
        }
        assert_eq!(crossed_at, Some(10));
    }

    #[test]
    fn many_addresses_of_a_block_each_under_their_line_cross_the_blocks_line_together() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        // 20 addresses of one /24 with 9 failures each: 90 points apiece, 1,800 together.
        let mut crossed = Crossed::default();
        let mut failures = 0;
        'flood: for host in 1..=20_u8 {
            for _ in 0..9 {
                failures += 1;
                let now = failures * 10;
                let at = board.offend_from(
                    &source(v4(198, 51, 100, host), None),
                    Offence::InvalidSignature,
                    now,
                );
                if at.any() {
                    crossed = at;
                    break 'flood;
                }
            }
        }
        assert_eq!(
            crossed,
            Crossed {
                subnet: true,
                ..Crossed::default()
            }
        );
        // 500 points at 10 a failure, and a little decay in the half second the flood takes.
        assert!((50..=52).contains(&failures), "{failures}");
        // Another block is untouched.
        assert_eq!(board.subnet_score(v4(198, 51, 101, 1), 600), 0);
        assert_eq!(board.would_have_banned_subnet(), 1);
    }

    #[test]
    fn one_address_that_keeps_returning_never_takes_its_block_with_it() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let (flooder, neighbour) = (v4(203, 0, 113, 5), v4(203, 0, 113, 6));
        let mut address_bans = 0;
        // Eleven failures, a ban, the ban's 10 s, again: an hour of it.
        for cycle in 0..360_i64 {
            for n in 0..11 {
                let now = cycle * 10_000 + n * 100;
                let crossed =
                    board.offend_from(&source(flooder, None), Offence::InvalidSignature, now);
                assert!(!crossed.subnet, "cycle {cycle} failure {n}");
                address_bans += i32::from(crossed.address);
            }
        }
        assert_eq!(address_bans, 360);
        // The block carries almost nothing of it, so a neighbour's mistakes are its own.
        assert!(board.subnet_score(neighbour, 3_600_000) < 100);
    }

    /// Two offences of 10 points and four of 25, 100 ms apart: the address crosses its line of 100
    /// at 120.
    const MIXED: [Offence; 6] = [
        Offence::InvalidSignature,
        Offence::RateLimited,
        Offence::Refused,
        Offence::HandshakeRefused,
        Offence::Refused,
        Offence::HandshakeRefused,
    ];

    #[test]
    fn one_address_that_overshoots_its_line_never_takes_its_block_with_it() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let (flooder, neighbour) = (v4(203, 0, 113, 5), v4(203, 0, 113, 6));
        let mut address_bans = 0;
        // The six offences, a ban, the ban's 10 s, again: an hour of it.
        for cycle in 0..360_i64 {
            for (n, offence) in (0_i64..).zip(MIXED) {
                let now = cycle * 10_000 + n * 100;
                let crossed = board.offend_from(&source(flooder, None), offence, now);
                assert!(!crossed.subnet, "cycle {cycle} offence {n}");
                address_bans += i32::from(crossed.address);
            }
        }
        assert_eq!(address_bans, 360);
        assert!(board.subnet_score(neighbour, 3_600_000) < 100);
    }

    #[test]
    fn an_address_that_crosses_its_line_takes_all_its_points_out_of_its_block() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let (flooder, neighbour) = (v4(203, 0, 113, 5), v4(203, 0, 113, 6));
        board.offend_from(&source(neighbour, None), Offence::Refused, 0);
        let mut crossed = Crossed::default();
        for offence in MIXED {
            crossed = board.offend_from(&source(flooder, None), offence, 0);
        }
        assert!(crossed.address && !crossed.subnet);
        // The flooder's 120 points leave the block with it: the neighbour's 25 are what is left.
        assert_eq!(board.subnet_score(neighbour, 0), 25);
        assert_eq!(board.score(flooder, 0), 0);
    }

    #[test]
    fn the_offence_that_takes_an_address_over_its_line_does_not_ban_its_block() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let host = |n: u8| source(v4(203, 0, 113, n), None);
        // Five addresses of one /24 at 95 points each: 475 in the block, all under their lines.
        for n in 1..=5 {
            for offence in [Offence::Refused; 3]
                .into_iter()
                .chain([Offence::RateLimited; 2])
            {
                assert!(!board.offend_from(&host(n), offence, 0).any());
            }
        }
        assert_eq!(board.subnet_score(v4(203, 0, 113, 9), 0), 475);
        // The fifth crosses its own line with 25 more: it is banned, and its points leave the
        // block, which keeps the other four's 380 and is not banned.
        let crossed = board.offend_from(&host(5), Offence::Refused, 0);
        assert_eq!(
            crossed,
            Crossed {
                address: true,
                ..Crossed::default()
            }
        );
        assert_eq!(board.subnet_score(v4(203, 0, 113, 9), 0), 380);
    }

    #[test]
    fn the_addresses_of_an_ipv6_64_are_one_address_for_the_scores() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        let ip = |n: u16| IpAddr::from([0x2001, 0xdb8, 1, 1, 0, 0, 0, n]);
        // A refusal of 25 points from each of four addresses of one /64: the /64 crosses the
        // address line of 100 at the fourth, as one IPv4 address would.
        for n in 1..=3 {
            assert!(
                !board
                    .offend_from(&source(ip(n), None), Offence::Refused, 0)
                    .any()
            );
        }
        assert_eq!(board.score(ip(9), 0), 75);
        let crossed = board.offend_from(&source(ip(4), None), Offence::Refused, 0);
        assert_eq!(
            crossed,
            Crossed {
                address: true,
                ..Crossed::default()
            }
        );
        assert_eq!(board.score(ip(1), 0), 0, "the score began again");
        // Another /64 of the same /48 has a score of its own.
        let elsewhere = IpAddr::from([0x2001, 0xdb8, 1, 2, 0, 0, 0, 1]);
        assert_eq!(board.score(elsewhere, 0), 0);
        assert_eq!(board.subnet_score(elsewhere, 0), 0);
    }

    #[test]
    fn without_enforcement_every_key_is_recorded_and_none_asked_for() {
        let mut board = ScoreBoard::new(ScoreRules {
            enforce: false,
            ..ScoreRules::default()
        });
        for n in 0..120_u8 {
            let from = source(v4(10, n, 0, 1), Some(1));
            let crossed = board.offend_from(&from, Offence::InvalidSignature, 0);
            assert!(!crossed.any());
        }
        assert_eq!(board.would_have_banned_node(), 12);
        assert!(board.would_have_banned_subnet() == 0 && board.would_have_banned() == 0);
    }

    #[test]
    fn the_tables_of_nodes_and_subnets_are_bounded_too() {
        let mut board = ScoreBoard::new(ScoreRules::default());
        for n in 0..(SCORED_SOURCES + 50) {
            let n = u32::try_from(n).unwrap();
            let [a, b, c, d] = n.to_be_bytes();
            let id = [
                a, b, c, d, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ];
            let ip = IpAddr::from([1, b, c, d]);
            board.offend_from(
                &Source {
                    ip,
                    node_id: Some(id),
                },
                Offence::InvalidSignature,
                0,
            );
        }
        assert_eq!(board.nodes.scores.len(), SCORED_SOURCES);
        assert_eq!(board.addresses.scores.len(), SCORED_SOURCES);
        assert!(board.subnets.scores.len() <= SCORED_SOURCES);
    }

    #[test]
    fn the_weights_are_25_for_a_refusal_and_a_failed_handshake_and_10_for_the_rest() {
        let rules = ScoreRules::default();
        assert_eq!(
            (
                rules.refused,
                rules.rate_limited,
                rules.invalid_signature,
                rules.handshake_refused
            ),
            (25, 10, 10, 25)
        );
        // A refusal four times, a 429 ten times and a failed check four times each cross 100.
        for (offence, times) in [
            (Offence::Refused, 4),
            (Offence::RateLimited, 10),
            (Offence::InvalidSignature, 10),
            (Offence::HandshakeRefused, 4),
        ] {
            let mut board = ScoreBoard::new(rules);
            let source = Source::address(ip(2));
            for time in 1..=times {
                let crossed = board.offend_from(&source, offence, 0).address;
                assert_eq!(crossed, time == times, "{offence:?} after {time}");
            }
        }
    }

    #[test]
    fn only_the_answers_below_499_are_banned_for_by_the_reference() {
        assert!(Offence::Refused.banned_by_the_reference());
        assert!(Offence::RateLimited.banned_by_the_reference());
        assert!(!Offence::InvalidSignature.banned_by_the_reference());
        assert!(!Offence::HandshakeRefused.banned_by_the_reference());
    }
}
