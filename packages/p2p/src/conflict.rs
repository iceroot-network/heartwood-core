//! The sanction of a peer whose chain conflicts with local finality (`docs/finality.md` section 7,
//! Conflicting peers; `wire.md`, Session policy).
//!
//! From the moment the node finds the conflict it takes nothing from the peer: the client forgets
//! it, and no block, tip, candidate or peer list of it is read ([`ConflictSanctions::takes_from`]).
//! For one minute ([`FETCH_MINUTE_MS`]) the server still answers the peer's `getStatus` and
//! `getCommonBlocks`, and at most [`PAGES_PER_MINUTE`] of its `getBlocks`, so that it can fetch the
//! node's branch; any other request of it is refused without fault ([`Serve::NotAnswered`]). At
//! the end of the minute its sessions are closed and its node id is refused for the period
//! (`finalityConflictDisconnectSeconds`), which starts then. After the period it is admitted
//! again, and sanctioned again only if it still serves the conflict.
//!
//! The sanction is no fault: nothing here touches the scores, the bans or the violations. It is
//! held by node id; an address stands in only for a connection that proved no node key. A
//! sanction found again in its minute or its period changes nothing (both lengths are fixed). The
//! table holds at most [`SANCTIONS_KEPT`] sanctions; the one that ends first goes first. It is
//! node-local memory, in no store and no digest.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use heartwood_kernel::{Clock, debug, info};
use heartwood_p2p_wire::RouteId;
use indexmap::IndexMap;

use crate::monitor::PAGES_PER_MINUTE;
use crate::scoring::NodeKey;
use crate::seams::VerifiedKeys;

/// The minute in which a conflicting peer's fetch is still answered, in milliseconds.
pub const FETCH_MINUTE_MS: i64 = 60_000;
/// The sanctions the table holds, at most.
pub const SANCTIONS_KEPT: usize = 1_024;

/// Whom a sanction is held against: a node id, or the address of a connection that proved none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    /// The node id of the peer's key.
    Node(NodeKey),
    /// The address of a peer that proved no node key.
    Address(IpAddr),
}

/// What the server does with a request of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serve {
    /// Answer it as any other.
    Answer,
    /// Refuse it without fault: the peer is sanctioned, and the route is not one of its fetch,
    /// or its pages of the minute are used.
    NotAnswered,
}

/// Where a sanction stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The minute that started at `from_ms`, with the `getBlocks` pages answered in it.
    Minute { from_ms: i64, pages: usize },
    /// The period that ends at `until_ms`; `closed` once the sessions were closed at its start.
    Period { until_ms: i64, closed: bool },
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// The address the conflict was found at.
    ip: IpAddr,
    phase: Phase,
}

/// The sanctions of peers whose chain conflicts with local finality.
pub struct ConflictSanctions {
    period_ms: i64,
    clock: Arc<dyn Clock>,
    keys: Option<Arc<dyn VerifiedKeys>>,
    table: Mutex<IndexMap<Key, Entry>>,
}

impl ConflictSanctions {
    /// Sanctions whose period is `period`, timed by `clock`. Without [`ConflictSanctions::with_keys`]
    /// every peer is held by its address.
    pub fn new(period: Duration, clock: Arc<dyn Clock>) -> ConflictSanctions {
        ConflictSanctions {
            period_ms: i64::try_from(period.as_millis()).unwrap_or(i64::MAX),
            clock,
            keys: None,
            table: Mutex::new(IndexMap::new()),
        }
    }

    /// These sanctions, holding a peer by the node id `keys` verified for its address.
    #[must_use]
    pub fn with_keys(mut self, keys: Arc<dyn VerifiedKeys>) -> ConflictSanctions {
        self.keys = Some(keys);
        self
    }

    /// The node id the node's own dial to `ip` verified (the session the conflict is found over),
    /// or that of the last `wss://` connection with `ip` when no dial verified one.
    fn verified(&self, ip: IpAddr) -> Option<NodeKey> {
        let node_id = self.keys.as_ref()?.dialed_node_id(ip)?;
        heartwood_primitives::hex::decode_array(&node_id).ok()
    }

    /// The table, with every minute that ended moved to its period and every period that ended
    /// taken out.
    fn table(&self) -> MutexGuard<'_, IndexMap<Key, Entry>> {
        let now = self.clock.monotonic_ms();
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        for (key, entry) in table.iter_mut() {
            if let Phase::Minute { from_ms, .. } = entry.phase
                && now.saturating_sub(from_ms) >= FETCH_MINUTE_MS
            {
                let until_ms = from_ms
                    .saturating_add(FETCH_MINUTE_MS)
                    .saturating_add(self.period_ms);
                entry.phase = Phase::Period {
                    until_ms,
                    closed: false,
                };
                let seconds = self.period_ms / 1_000;
                info!(
                    "Finality conflict sanction: peer {} (node {}) is disconnected for {seconds} s (finality_conflict)",
                    entry.ip,
                    shown(key)
                );
            }
        }
        table.retain(|key, entry| match entry.phase {
            Phase::Period { until_ms, .. } if until_ms <= now => {
                info!(
                    "Finality conflict sanction: node {} may connect again",
                    shown(key)
                );
                false
            }
            _ => true,
        });
        table
    }

    /// The peer at `ip` holds a chain that conflicts with local finality: its minute starts,
    /// unless it is in a minute or a period already. Whether a minute started.
    pub fn found(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let key = self.verified(ip).map_or(Key::Address(ip), Key::Node);
        let from_ms = self.clock.monotonic_ms();
        let mut table = self.table();
        if table.contains_key(&key) {
            return false;
        }
        let phase = Phase::Minute { from_ms, pages: 0 };
        table.insert(key, Entry { ip, phase });
        while table.len() > SANCTIONS_KEPT {
            let ends = |entry: &Entry| match entry.phase {
                Phase::Minute { from_ms, .. } => from_ms
                    .saturating_add(FETCH_MINUTE_MS)
                    .saturating_add(self.period_ms),
                Phase::Period { until_ms, .. } => until_ms,
            };
            let first = (table.iter().enumerate())
                .min_by_key(|(_, (_, entry))| ends(entry))
                .map(|(at, _)| at);
            if let Some(at) = first {
                table.shift_remove_index(at);
            }
        }
        info!(
            "Finality conflict sanction: peer {ip} (node {}) holds a chain without the local finalized block; nothing is taken from it, and its fetch is answered for 60 s",
            shown(&key)
        );
        true
    }

    /// Whether the node takes anything from the peer at `ip`: not while the node id the node's
    /// dial to it verified is sanctioned (an address with no verified key: while a sanction found
    /// at it holds). Another node id at the same address is not held to the sanction.
    pub fn takes_from(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let verified = self.verified(ip);
        let table = self.table();
        match verified {
            Some(node) => !table.contains_key(&Key::Node(node)),
            None => !table.values().any(|entry| entry.ip == ip),
        }
    }

    /// What the server does with a request on `route` of the caller at `ip`, whose session proved
    /// `node` (if it did): in the minute it answers `getStatus`, `getCommonBlocks` and the first
    /// [`PAGES_PER_MINUTE`] `getBlocks`, and nothing else; in the period nothing. The forger's
    /// requests (`from_forger`) and those of a peer with no sanction are answered.
    pub fn serve(
        &self,
        (node, ip): (Option<NodeKey>, IpAddr),
        from_forger: bool,
        route: RouteId,
    ) -> Serve {
        if from_forger {
            return Serve::Answer;
        }
        let key = node.map_or(Key::Address(ip.to_canonical()), Key::Node);
        let mut table = self.table();
        let Some(entry) = table.get_mut(&key) else {
            return Serve::Answer;
        };
        let served = match (&mut entry.phase, route) {
            (Phase::Minute { .. }, RouteId::GetStatus | RouteId::GetCommonBlocks) => Serve::Answer,
            (Phase::Minute { pages, .. }, RouteId::GetBlocks) if *pages < PAGES_PER_MINUTE => {
                *pages = pages.saturating_add(1);
                Serve::Answer
            }
            _ => Serve::NotAnswered,
        };
        if served == Serve::NotAnswered {
            debug!(
                "Finality conflict sanction: a {} request of node {} was not answered",
                route.path(),
                shown(&key)
            );
        }
        served
    }

    /// Whether a new session of the node `node` is refused now: in its period (its minute admits
    /// it).
    pub fn refuses_session(&self, node: NodeKey) -> bool {
        let table = self.table();
        matches!(
            table.get(&Key::Node(node)).map(|entry| entry.phase),
            Some(Phase::Period { .. })
        )
    }

    /// The sanctions whose minute has ended since the last call: their sessions are to be closed
    /// now. The periods that ended are taken out.
    pub fn due(&self) -> Vec<Key> {
        let mut table = self.table();
        let mut due = Vec::new();
        for (key, entry) in table.iter_mut() {
            if let Phase::Period { closed, .. } = &mut entry.phase
                && !*closed
            {
                *closed = true;
                due.push(*key);
            }
        }
        due
    }

    /// The number of sanctions held.
    pub fn len(&self) -> usize {
        self.table().len()
    }

    /// Whether no sanction is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A sanction's key as the log lines show it: the node id in hexadecimal, or `none`.
fn shown(key: &Key) -> String {
    match key {
        Key::Node(node) => heartwood_primitives::hex::encode(node),
        Key::Address(_) => "none".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seams::VerifiedKey;
    use heartwood_kernel::ManualClock;
    use std::collections::HashMap;

    const NOW: i64 = 1_800_000_000_000;
    const PERIOD_MS: i64 = 600_000;

    /// The node ids the TLS handshakes verified, by address.
    #[derive(Default)]
    struct Keys(Mutex<HashMap<IpAddr, NodeKey>>);

    impl Keys {
        fn set(&self, ip: IpAddr, node: NodeKey) {
            self.0.lock().unwrap().insert(ip, node);
        }
    }

    impl VerifiedKeys for Keys {
        fn verified_key(&self, ip: IpAddr) -> Option<VerifiedKey> {
            let node = *self.0.lock().unwrap().get(&ip)?;
            Some(VerifiedKey {
                node_id: heartwood_primitives::hex::encode(&node),
                pinned: false,
            })
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    struct Setup {
        sanctions: ConflictSanctions,
        clock: Arc<ManualClock>,
        keys: Arc<Keys>,
    }

    /// Sanctions with a period of 600 s, and peer `n` at address `n` with the node id `[n; 32]`.
    fn setup() -> Setup {
        let clock = Arc::new(ManualClock::new(NOW));
        let keys = Arc::new(Keys::default());
        for n in 1..=3 {
            keys.set(ip(n), [n; 32]);
        }
        let period = Duration::from_millis(u64::try_from(PERIOD_MS).unwrap());
        let sanctions = ConflictSanctions::new(period, clock.clone()).with_keys(keys.clone());
        Setup {
            sanctions,
            clock,
            keys,
        }
    }

    fn serve(s: &Setup, n: u8, route: RouteId) -> Serve {
        s.sanctions.serve((Some([n; 32]), ip(n)), false, route)
    }

    #[test]
    fn a_conflict_starts_a_minute_in_which_the_fetch_routes_are_answered() {
        let s = setup();
        assert!(s.sanctions.takes_from(ip(1)));
        assert!(s.sanctions.found(ip(1)));
        assert!(!s.sanctions.takes_from(ip(1)));
        assert_eq!(serve(&s, 1, RouteId::GetCommonBlocks), Serve::Answer);
        assert_eq!(serve(&s, 1, RouteId::GetBlocks), Serve::Answer);
        // Its sessions are admitted in the minute, and no other peer is touched.
        assert!(!s.sanctions.refuses_session([1; 32]));
        assert!(s.sanctions.takes_from(ip(2)));
        assert_eq!(serve(&s, 2, RouteId::PostBlock), Serve::Answer);
    }

    #[test]
    fn in_the_minute_the_status_route_is_answered() {
        let s = setup();
        s.sanctions.found(ip(1));
        for _ in 0..20 {
            assert_eq!(serve(&s, 1, RouteId::GetStatus), Serve::Answer);
            assert_eq!(serve(&s, 1, RouteId::GetCommonBlocks), Serve::Answer);
        }
    }

    #[test]
    fn in_the_minute_other_routes_are_not_answered() {
        let s = setup();
        s.sanctions.found(ip(1));
        for route in [
            RouteId::GetPeers,
            RouteId::PostBlock,
            RouteId::GetUnconfirmedTransactions,
            RouteId::PostTransactions,
        ] {
            assert_eq!(serve(&s, 1, route), Serve::NotAnswered, "{route:?}");
        }
    }

    #[test]
    fn the_thirteenth_page_of_the_minute_is_not_answered() {
        let s = setup();
        s.sanctions.found(ip(1));
        for page in 0..PAGES_PER_MINUTE {
            assert_eq!(serve(&s, 1, RouteId::GetBlocks), Serve::Answer, "{page}");
            s.clock.advance(1_000);
        }
        assert_eq!(serve(&s, 1, RouteId::GetBlocks), Serve::NotAnswered);
        // The status and the search are still answered, and the session is kept to the minute's
        // end.
        assert_eq!(serve(&s, 1, RouteId::GetStatus), Serve::Answer);
        assert!(s.sanctions.due().is_empty());
    }

    #[test]
    fn at_the_end_of_the_minute_the_node_id_is_due_and_refused_for_the_period() {
        let s = setup();
        s.sanctions.found(ip(1));
        s.clock.advance(FETCH_MINUTE_MS - 1);
        assert!(s.sanctions.due().is_empty());
        assert!(!s.sanctions.refuses_session([1; 32]));
        s.clock.advance(1);
        assert_eq!(s.sanctions.due(), vec![Key::Node([1; 32])]);
        // Due once.
        assert!(s.sanctions.due().is_empty());
        assert!(s.sanctions.refuses_session([1; 32]));
        assert!(!s.sanctions.takes_from(ip(1)));
        for route in [
            RouteId::GetStatus,
            RouteId::GetCommonBlocks,
            RouteId::GetBlocks,
        ] {
            assert_eq!(serve(&s, 1, route), Serve::NotAnswered, "{route:?}");
        }
    }

    #[test]
    fn the_period_is_the_option_s_and_starts_at_the_end_of_the_minute() {
        let s = setup();
        s.sanctions.found(ip(1));
        s.clock.advance(FETCH_MINUTE_MS + PERIOD_MS - 1);
        assert!(s.sanctions.refuses_session([1; 32]));
        s.clock.advance(1);
        assert!(!s.sanctions.refuses_session([1; 32]));
        // A period of one second.
        let short = ConflictSanctions::new(Duration::from_secs(1), s.clock.clone());
        short.found(ip(5));
        s.clock.advance(FETCH_MINUTE_MS);
        assert!(!short.takes_from(ip(5)));
        s.clock.advance(999);
        assert!(!short.takes_from(ip(5)));
        s.clock.advance(1);
        assert!(short.takes_from(ip(5)));
    }

    #[test]
    fn a_step_of_the_wall_clock_neither_ends_a_sanction_early_nor_makes_it_last() {
        for step in [3_600_000, -3_600_000] {
            let s = setup();
            s.sanctions.found(ip(1));
            s.clock.step(step);
            assert!(
                !s.sanctions.refuses_session([1; 32]),
                "{step}: in its minute"
            );
            s.clock.advance(FETCH_MINUTE_MS);
            assert!(
                s.sanctions.refuses_session([1; 32]),
                "{step}: in its period"
            );
            s.clock.advance(PERIOD_MS);
            assert!(s.sanctions.takes_from(ip(1)), "{step}: over");
        }
    }

    #[test]
    fn after_the_period_the_node_id_is_admitted_again() {
        let s = setup();
        s.sanctions.found(ip(1));
        s.clock.advance(FETCH_MINUTE_MS + PERIOD_MS);
        assert!(!s.sanctions.refuses_session([1; 32]));
        assert!(s.sanctions.takes_from(ip(1)));
        assert_eq!(serve(&s, 1, RouteId::PostBlock), Serve::Answer);
        assert!(s.sanctions.is_empty());
    }

    #[test]
    fn a_conflict_found_again_in_the_minute_or_the_period_changes_nothing() {
        let s = setup();
        assert!(s.sanctions.found(ip(1)));
        s.clock.advance(30_000);
        assert!(!s.sanctions.found(ip(1)));
        s.clock.advance(30_000);
        assert_eq!(s.sanctions.due(), vec![Key::Node([1; 32])]);
        s.clock.advance(PERIOD_MS - 1);
        assert!(!s.sanctions.found(ip(1)));
        assert!(s.sanctions.refuses_session([1; 32]));
        s.clock.advance(1);
        assert!(!s.sanctions.refuses_session([1; 32]));
    }

    #[test]
    fn a_conflict_found_after_the_period_starts_a_new_minute() {
        let s = setup();
        s.sanctions.found(ip(1));
        s.clock.advance(FETCH_MINUTE_MS + PERIOD_MS);
        assert!(s.sanctions.found(ip(1)));
        assert!(!s.sanctions.refuses_session([1; 32]));
        assert_eq!(serve(&s, 1, RouteId::GetBlocks), Serve::Answer);
        s.clock.advance(FETCH_MINUTE_MS);
        assert_eq!(s.sanctions.due(), vec![Key::Node([1; 32])]);
    }

    #[test]
    fn another_node_id_from_the_same_address_is_not_sanctioned() {
        let s = setup();
        s.sanctions.found(ip(1));
        // Another node at the same address.
        s.keys.set(ip(1), [9; 32]);
        assert!(s.sanctions.takes_from(ip(1)));
        let other = s
            .sanctions
            .serve((Some([9; 32]), ip(1)), false, RouteId::PostBlock);
        assert_eq!(other, Serve::Answer);
        s.clock.advance(FETCH_MINUTE_MS);
        assert!(!s.sanctions.refuses_session([9; 32]));
        assert!(s.sanctions.refuses_session([1; 32]));
        // The sanctioned node id at another address is still held.
        s.keys.set(ip(4), [1; 32]);
        assert!(!s.sanctions.takes_from(ip(4)));
    }

    #[test]
    fn the_sanction_falls_on_the_dialled_node_id_not_on_a_later_caller_from_the_same_address() {
        use crate::tls::{NodeId, PeerKey, PeerKeys, Standing};
        let clock = Arc::new(ManualClock::new(NOW));
        let keys = Arc::new(PeerKeys::new());
        let key = |n: u8, inbound| PeerKey {
            node_id: NodeId([n; 32]),
            standing: Standing::KeyVerified,
            inbound,
        };
        // The node dials relay 1 at the address; relay 2, behind the same address, then calls it.
        keys.record(ip(1), key(1, false));
        keys.record(ip(1), key(2, true));
        let sanctions =
            ConflictSanctions::new(Duration::from_secs(600), clock.clone()).with_keys(keys.clone());
        // The conflict is found over the dialled session: relay 1 is sanctioned.
        assert!(sanctions.found(ip(1)));
        assert!(!sanctions.takes_from(ip(1)));
        let caller = sanctions.serve((Some([2; 32]), ip(1)), false, RouteId::PostBlock);
        assert_eq!(caller, Serve::Answer);
        let dialled = sanctions.serve((Some([1; 32]), ip(1)), false, RouteId::PostBlock);
        assert_eq!(dialled, Serve::NotAnswered);
        clock.advance(FETCH_MINUTE_MS);
        assert_eq!(sanctions.due(), vec![Key::Node([1; 32])]);
        assert!(sanctions.refuses_session([1; 32]));
        assert!(!sanctions.refuses_session([2; 32]));
        // The server forgets the address's last key when it refuses a caller; the dialled id
        // still stands for it, so the node does not hold every node behind the address.
        keys.forget(ip(1));
        assert!(!sanctions.takes_from(ip(1)));
        keys.record(ip(1), key(3, false));
        assert!(sanctions.takes_from(ip(1)));
    }

    #[test]
    fn a_connection_without_a_node_id_is_sanctioned_by_its_address() {
        let s = setup();
        assert!(s.sanctions.found(ip(7)));
        assert!(!s.sanctions.takes_from(ip(7)));
        let unkeyed = s.sanctions.serve((None, ip(7)), false, RouteId::PostBlock);
        assert_eq!(unkeyed, Serve::NotAnswered);
        s.clock.advance(FETCH_MINUTE_MS);
        assert_eq!(s.sanctions.due(), vec![Key::Address(ip(7))]);
        // An address whose verified key was forgotten is still held by the address it was
        // found at.
        s.sanctions.found(ip(2));
        s.keys.0.lock().unwrap().remove(&ip(2));
        assert!(!s.sanctions.takes_from(ip(2)));
    }

    #[test]
    fn the_table_keeps_its_bound_and_lets_the_earliest_end_go_first() {
        let clock = Arc::new(ManualClock::new(NOW));
        let sanctions = ConflictSanctions::new(Duration::from_secs(600), clock.clone());
        let byte = |n: usize| u8::try_from(n).unwrap();
        let address = |n: usize| IpAddr::from([10, 0, byte(n / 256), byte(n % 256)]);
        for n in 0..SANCTIONS_KEPT {
            assert!(sanctions.found(address(n)));
            clock.advance(1);
        }
        assert_eq!(sanctions.len(), SANCTIONS_KEPT);
        assert!(sanctions.found(address(SANCTIONS_KEPT)));
        assert_eq!(sanctions.len(), SANCTIONS_KEPT);
        // The first found ends first and went; the others are held.
        assert!(sanctions.takes_from(address(0)));
        assert!(!sanctions.takes_from(address(1)));
        assert!(!sanctions.takes_from(address(SANCTIONS_KEPT)));
    }

    #[test]
    fn the_forger_s_requests_are_never_judged() {
        let s = setup();
        s.sanctions.found(ip(1));
        let forger = s
            .sanctions
            .serve((Some([1; 32]), ip(1)), true, RouteId::PostBlock);
        assert_eq!(forger, Serve::Answer);
        s.clock.advance(FETCH_MINUTE_MS);
        let forger = s
            .sanctions
            .serve((Some([1; 32]), ip(1)), true, RouteId::GetBlocks);
        assert_eq!(forger, Serve::Answer);
    }
}
