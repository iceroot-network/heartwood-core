//! The acceptance of candidate peers over a fake client, the peer rules' stand-ins and the
//! kernel's address lists, on tokio's paused clock: discovery off, the address rules, the pending
//! mark, the whitelist and the blacklist, the same-subnet cap, a known peer pinged again, a new
//! peer pinged, stored and reported, and the ping's race against `verifyTimeout`.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod peer_fakes;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::{Event, ManualClock};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::communicator::BlocksRequest;
use heartwood_p2p::errors::{DownloadError, PingError};
use heartwood_p2p::processor::MAX_PEERS;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient};
use heartwood_p2p::{
    AcceptOptions, DownloadedBlock, P2pOptions, Peer, PeerProcessor, PeerRepository, PeerState,
    ProcessorParts, SharedPeer,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate, PeerAddress};
use peer_fakes::*;

/// How the fake client answers a ping.
#[derive(Debug, Clone, Copy)]
enum Ping {
    /// The peer answers, with this version, after this long.
    Answers(&'static str, Duration),
    /// The ping fails.
    Fails,
}

/// A client whose ping answers as it was told per IP (by default at once, version 4.3.1), and
/// which records the pings and disconnects.
#[derive(Default)]
struct Client {
    plans: Mutex<HashMap<IpAddr, Ping>>,
    pinged: Mutex<Vec<(IpAddr, Duration, bool)>>,
    disconnected: Mutex<Vec<IpAddr>>,
    pending_while_pinged: Mutex<Vec<bool>>,
    repository: Mutex<Option<Arc<PeerRepository>>>,
}

impl Client {
    fn plan(&self, ip: IpAddr, ping: Ping) {
        self.plans.lock().unwrap().insert(ip, ping);
    }

    fn pinged(&self) -> Vec<IpAddr> {
        self.pinged
            .lock()
            .unwrap()
            .iter()
            .map(|(ip, ..)| *ip)
            .collect()
    }
}

impl PeerClient for Client {
    async fn ping(
        &self,
        peer: &SharedPeer,
        timeout: Duration,
        attest: bool,
        force: bool,
        skip_common_blocks: bool,
    ) -> Result<Option<PeerState>, PingError> {
        assert!(!force && !skip_common_blocks);
        self.pinged
            .lock()
            .unwrap()
            .push((peer.ip(), timeout, attest));
        if let Some(repository) = self.repository.lock().unwrap().as_ref() {
            self.pending_while_pinged
                .lock()
                .unwrap()
                .push(repository.has_pending(peer.ip()));
        }
        let plan = self.plans.lock().unwrap().get(&peer.ip()).copied();
        match plan.unwrap_or(Ping::Answers("4.3.1", Duration::ZERO)) {
            Ping::Answers(version, after) => {
                tokio::time::sleep(after).await;
                peer.with(|peer| {
                    peer.version = Some(version.to_owned());
                    peer.stale = false;
                });
                Ok(None)
            }
            Ping::Fails => Err(PingError::VerificationFailed),
        }
    }

    async fn get_peers(
        &self,
        _peer: &SharedPeer,
        _silent: bool,
    ) -> Option<Vec<DiscoveryCandidate>> {
        unreachable!("acceptance asks for no peers")
    }

    async fn has_common_blocks(
        &self,
        _peer: &SharedPeer,
        _ids: &[BlockId],
        _timeout: Duration,
    ) -> Option<CommonBlock> {
        unreachable!("acceptance asks for no common blocks")
    }

    async fn get_peer_blocks(
        &self,
        _peer: &SharedPeer,
        _request: BlocksRequest,
    ) -> Result<Vec<DownloadedBlock>, DownloadError> {
        unreachable!("acceptance asks for no blocks")
    }

    async fn get_unconfirmed_transactions(
        &self,
        _peer: &SharedPeer,
        _exclude: &[TransactionId],
    ) -> Vec<Vec<u8>> {
        unreachable!("acceptance asks for no transactions")
    }

    async fn post_block(&self, _peer: &SharedPeer, _block: &ChainBlock) {
        unreachable!("acceptance posts nothing")
    }

    fn post_transactions(&self, _peer: &SharedPeer, _transactions: Arc<Vec<Vec<u8>>>) {
        unreachable!("acceptance posts nothing")
    }

    fn would_throttle(&self, _ip: IpAddr, _route: RouteId) -> bool {
        false
    }

    fn disconnect(&self, ip: IpAddr) {
        self.disconnected.lock().unwrap().push(ip);
    }

    fn remove_peer(&self, _ip: IpAddr) {
        unreachable!("acceptance removes no peer")
    }
}

struct Acceptance {
    client: Arc<Client>,
    repository: Arc<PeerRepository>,
    events: Arc<Events>,
    clock: Arc<ManualClock>,
    processor: PeerProcessor<Client, Rules>,
}

/// The host's own address in these tests.
const OWN: [u8; 4] = [198, 51, 100, 200];

fn acceptance(options: P2pOptions) -> Acceptance {
    let client = Arc::new(Client::default());
    let repository = Arc::new(PeerRepository::new());
    *client.repository.lock().unwrap() = Some(Arc::clone(&repository));
    let events = Arc::new(Events::default());
    let clock = Arc::new(ManualClock::new(START_MS));
    let processor = PeerProcessor::new(ProcessorParts {
        client: Arc::clone(&client),
        rules: Arc::new(Rules::default()),
        repository: Arc::clone(&repository),
        events: events.clone(),
        options: Arc::new(options),
        interfaces: vec![IpAddr::from(OWN)],
        clock: clock.clone(),
    });
    Acceptance {
        client,
        repository,
        events,
        clock,
        processor,
    }
}

fn candidate(ip: &str) -> PeerAddress {
    PeerAddress {
        ip: ip.to_owned(),
        port: 4002,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

const PLAIN: AcceptOptions = AcceptOptions {
    seed: false,
    less_verbose: false,
    dialled: false,
    discovery_id: None,
};

#[tokio::test(start_paused = true)]
async fn a_new_peer_is_pending_while_pinged_then_stored_and_reported() {
    let accept = acceptance(options());
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    let stored = accept.repository.get(ip("192.0.2.1")).unwrap();
    assert_eq!(stored.port(), 4002);
    assert_eq!(stored.snapshot().version.as_deref(), Some("4.3.1"));
    assert!(!accept.repository.has_pending(ip("192.0.2.1")));
    assert_eq!(*accept.client.pending_while_pinged.lock().unwrap(), [true]);
    // A full ping with verifyTimeout and the current slot.
    let pinged = accept.client.pinged.lock().unwrap().clone();
    assert_eq!(pinged, [(ip("192.0.2.1"), Duration::from_secs(60), true)]);
    assert_eq!(accept.events.all(), [Event::PeerAdded]);
    assert!(accept.client.disconnected.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_peer_the_node_dials_is_marked_dialled_and_one_that_named_itself_is_not() {
    let accept = acceptance(options());
    let dialled = AcceptOptions {
        dialled: true,
        ..PLAIN
    };
    for (address, how) in [("192.0.2.1", PLAIN), ("198.51.100.1", dialled)] {
        accept
            .processor
            .validate_and_accept(candidate(address), how)
            .await;
    }
    let dialled_of = |address: &str| {
        accept
            .repository
            .get(ip(address))
            .unwrap()
            .snapshot()
            .dialled
    };
    assert!(!dialled_of("192.0.2.1"), "it named itself in a request");
    assert!(dialled_of("198.51.100.1"));
    // Found by the node's own discovery later, the first becomes one it dialled.
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), dialled)
        .await;
    assert!(dialled_of("192.0.2.1"));
}

#[tokio::test(start_paused = true)]
async fn a_failed_or_late_ping_disconnects_the_new_peer() {
    let accept = acceptance(options());
    accept.client.plan(ip("192.0.2.1"), Ping::Fails);
    let late = Ping::Answers("4.3.1", Duration::from_secs(61));
    accept.client.plan(ip("192.0.2.2"), late);
    for address in ["192.0.2.1", "192.0.2.2"] {
        accept
            .processor
            .validate_and_accept(candidate(address), PLAIN)
            .await;
    }
    assert!(accept.repository.is_empty());
    assert!(accept.repository.pending().is_empty());
    let disconnected = accept.client.disconnected.lock().unwrap().clone();
    assert_eq!(disconnected, [ip("192.0.2.1"), ip("192.0.2.2")]);
    assert!(accept.events.all().is_empty());
    // A ping that answers just inside verifyTimeout wins the race.
    accept.client.plan(
        ip("192.0.2.3"),
        Ping::Answers("4.3.1", Duration::from_secs(59)),
    );
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.3"), PLAIN)
        .await;
    assert!(accept.repository.has(ip("192.0.2.3")));
}

#[test]
fn two_acceptances_of_one_new_ip_on_two_threads_ping_it_once() {
    // The pending check and the mark are one step: whichever thread marks the IP first pings it
    // as a new peer, and the other stops.
    let runtime = || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_time().build().unwrap()
    };
    for round in 0..200 {
        let accept = acceptance(options());
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let (accept, start) = (&accept, &start);
                scope.spawn(move || {
                    let one = accept
                        .processor
                        .validate_and_accept(candidate("192.0.2.1"), PLAIN);
                    start.wait();
                    runtime().block_on(one);
                });
            }
        });
        // One ping of a new peer; a second acceptance that ran after the first had stored it
        // pings a known peer, which is not pending.
        let pending = accept.client.pending_while_pinged.lock().unwrap().clone();
        let new = pending.iter().filter(|pending| **pending).count();
        assert_eq!(new, 1, "round {round}");
        assert_eq!(accept.events.all(), [Event::PeerAdded], "round {round}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_ping_that_loses_the_race_runs_on() {
    // As the reference's: the race is lost at verifyTimeout, but the ping goes on and still sets
    // the known peer's state when the peer answers.
    let accept = acceptance(options());
    let known = peer(1);
    accept.repository.set(known.clone());
    let late = Ping::Answers("4.3.2", Duration::from_secs(61));
    accept.client.plan(known.ip(), late);
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert_eq!(known.snapshot().version, None);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(known.snapshot().version.as_deref(), Some("4.3.2"));
    assert!(!known.snapshot().stale);
}

#[tokio::test(start_paused = true)]
async fn a_known_peer_is_pinged_again() {
    let accept = acceptance(options());
    let known = peer(1);
    accept.repository.set(known.clone());
    // Stale: pinged.
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert_eq!(accept.client.pinged(), [known.ip()]);
    // Not stale any more: pinged again; a failed ping changes nothing.
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    accept.client.plan(known.ip(), Ping::Fails);
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert_eq!(accept.client.pinged().len(), 3);
    assert!(accept.repository.get(known.ip()).unwrap().same(&known));
    assert!(accept.events.all().is_empty());
    assert!(accept.client.disconnected.lock().unwrap().is_empty());
    assert_eq!(
        *accept.client.pending_while_pinged.lock().unwrap(),
        [false; 3]
    );
}

#[tokio::test(start_paused = true)]
async fn discovery_off_refuses_every_candidate() {
    let accept = acceptance(P2pOptions {
        disable_discovery: true,
        ..options()
    });
    let mut seed = candidate("192.0.2.1");
    let seeded = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        ..PLAIN
    };
    assert!(!accept.processor.validate_peer_ip(&mut seed, seeded));
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), seeded)
        .await;
    assert!(accept.client.pinged().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_address_rules_process_and_refuse_addresses() {
    let accept = acceptance(options());
    let valid = |address: &str| {
        let mut peer = candidate(address);
        let valid = accept.processor.validate_peer_ip(&mut peer, PLAIN);
        (valid, peer.ip)
    };
    // An IPv4-mapped IPv6 address becomes IPv4.
    assert_eq!(valid("::ffff:192.0.2.7"), (true, "192.0.2.7".to_owned()));
    assert!(valid("2001:db8::1").0);
    for refused in [
        "127.0.0.1",
        "10.0.0.1",
        "0.1.2.3",
        "not an address",
        "198.51.100.200",
    ] {
        assert!(!valid(refused).0, "{refused}");
    }
    let private = acceptance(P2pOptions {
        allow_private_ip_ranges: true,
        ..options()
    });
    let mut peer = candidate("10.0.0.1");
    assert!(private.processor.validate_peer_ip(&mut peer, PLAIN));
}

#[tokio::test(start_paused = true)]
async fn pending_peers_and_the_address_lists_refuse_candidates() {
    let accept = acceptance(P2pOptions {
        whitelist: vec!["192.0.2.*".to_owned(), "2001:db8::*".to_owned()],
        blacklist: vec!["192.0.2.66".to_owned()],
        ..options()
    });
    let valid = |address: &str| {
        accept
            .processor
            .validate_peer_ip(&mut candidate(address), PLAIN)
    };
    assert!(valid("192.0.2.1"));
    assert!(valid("2001:db8::5"));
    assert!(!valid("198.51.100.1"));
    assert!(!valid("192.0.2.66"));
    accept.repository.set_pending(peer(9));
    assert!(!valid("192.0.2.9"));
    // An empty whitelist allows everyone.
    let open = acceptance(P2pOptions {
        whitelist: Vec::new(),
        ..options()
    });
    assert!(
        open.processor
            .validate_peer_ip(&mut candidate("198.51.100.1"), PLAIN)
    );
}

#[tokio::test(start_paused = true)]
async fn the_same_subnet_cap_refuses_all_but_seeds() {
    let accept = acceptance(P2pOptions {
        max_same_subnet_peers: 2,
        ..options()
    });
    accept.repository.set(peer(1));
    accept.repository.set(peer(2));
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        ..PLAIN
    };
    assert!(
        !accept
            .processor
            .validate_peer_ip(&mut candidate("192.0.2.3"), PLAIN)
    );
    assert!(
        accept
            .processor
            .validate_peer_ip(&mut candidate("192.0.2.3"), seed)
    );
    // Another /24, and IPv6, are not capped by it.
    assert!(
        accept
            .processor
            .validate_peer_ip(&mut candidate("192.0.3.3"), PLAIN)
    );
    assert!(
        accept
            .processor
            .validate_peer_ip(&mut candidate("2001:db8::3"), PLAIN)
    );
}

#[tokio::test(start_paused = true)]
async fn one_subnet_cannot_fill_the_table_with_peers_it_was_not_given_as_seeds() {
    let accept = acceptance(options());
    let valid = |address: &str, options| {
        let mut candidate = candidate(address);
        accept.processor.validate_peer_ip(&mut candidate, options)
    };
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        ..PLAIN
    };
    // The default holds a /24 to 16 peers, far under its 256 addresses with sockets.
    for last in 1..=16u8 {
        accept.repository.set(peer(last));
    }
    assert!(
        !valid("192.0.2.200", PLAIN),
        "a seventeenth peer of the /24"
    );
    assert!(valid("192.0.2.200", seed), "a seed is not held to it");
    assert!(valid("198.51.100.1", PLAIN), "another /24");
    for last in 1..=16u16 {
        let address = format!("2001:db8:5::{last}");
        accept
            .repository
            .set(SharedPeer::new(Peer::new(ip(&address), 4002)));
    }
    assert!(
        !valid("2001:db8:5::ff", PLAIN),
        "a seventeenth peer of the /48"
    );
    assert!(valid("2001:db8:6::1", PLAIN));
}

#[tokio::test(start_paused = true)]
async fn ipv6_candidates_are_capped_per_48_and_seeds_are_not() {
    let accept = acceptance(P2pOptions {
        max_same_subnet_peers: 2,
        ..options()
    });
    for address in ["2001:db8:1:1::1", "2001:db8:1:2::1"] {
        let peer = SharedPeer::new(Peer::new(ip(address), 4002));
        accept.repository.set(peer);
    }
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        ..PLAIN
    };
    let valid = |address: &str, options| {
        let mut candidate = candidate(address);
        accept.processor.validate_peer_ip(&mut candidate, options)
    };
    // The reference caps no IPv6 address: a /64 held thousands of peers.
    assert!(!valid("2001:db8:1:ffff::9", PLAIN));
    assert!(valid("2001:db8:1:ffff::9", seed));
    assert!(valid("2001:db8:2::1", PLAIN));
    assert!(valid("192.0.2.1", PLAIN));
}

#[tokio::test(start_paused = true)]
async fn candidates_pinged_at_once_count_toward_the_subnet_cap() {
    let accept = acceptance(P2pOptions {
        max_same_subnet_peers: 1,
        ..options()
    });
    for last in [1, 2, 3] {
        let address = ip(&format!("192.0.2.{last}"));
        accept
            .client
            .plan(address, Ping::Answers("4.3.1", Duration::from_millis(50)));
    }
    let candidates = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(candidate);
    let accepting = candidates.map(|c| accept.processor.validate_and_accept(c, PLAIN));
    futures_util::future::join_all(accepting).await;
    // The reference counts only the peers it holds, so all three were accepted.
    assert_eq!(accept.repository.len(), 1);
    assert_eq!(accept.client.pinged(), [ip("192.0.2.1")]);
}

#[tokio::test(start_paused = true)]
async fn the_peers_are_capped_at_a_thousand_but_seeds_are_not() {
    let accept = acceptance(options());
    for n in 0..MAX_PEERS {
        let n = u16::try_from(n).unwrap();
        let address = IpAddr::from([0x2001, 0xdb8, n, 0, 0, 0, 0, 1]);
        accept
            .repository
            .set(SharedPeer::new(Peer::new(address, 4002)));
    }
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        ..PLAIN
    };
    let mut plain = candidate("192.0.2.1");
    assert!(!accept.processor.validate_peer_ip(&mut plain, PLAIN));
    assert!(accept.processor.validate_peer_ip(&mut plain, seed));
    accept.repository.forget(ip("2001:db8::1"));
    assert!(accept.processor.validate_peer_ip(&mut plain, PLAIN));
}

/// A peer at `2001:db8:<block>::<last>`, held by the node as one it dialled or as one that only
/// named itself.
fn held(block: u16, last: u16, dialled: bool) -> SharedPeer {
    let address = IpAddr::from([0x2001, 0xdb8, block, 0, 0, 0, 0, last]);
    SharedPeer::new(Peer {
        dialled,
        ..Peer::new(address, 4002)
    })
}

#[tokio::test(start_paused = true)]
async fn a_full_table_takes_an_honest_candidate_from_a_new_block() {
    let accept = acceptance(options());
    // 1,000 peers that named themselves, from 63 blocks: 16 each, and 8 in the last.
    for block in 0..62 {
        for last in 1..=16 {
            accept.repository.set(held(block, last, false));
        }
    }
    for last in 1..=8 {
        accept.repository.set(held(62, last, false));
    }
    assert_eq!(accept.repository.len(), MAX_PEERS);
    let newcomer = "2001:db8:100::1";
    accept
        .processor
        .validate_and_accept(candidate(newcomer), PLAIN)
        .await;
    assert!(
        accept.repository.has(ip(newcomer)),
        "the honest candidate is stored"
    );
    assert_eq!(accept.repository.len(), MAX_PEERS);
    // The newest peer of a fullest block went, and no other block lost one.
    let in_block = |block: u16| {
        let peers = accept.repository.peers();
        let held =
            |peer: &SharedPeer| matches!(peer.ip(), IpAddr::V6(v6) if v6.segments()[2] == block);
        peers.iter().filter(|peer| held(peer)).count()
    };
    let lost: Vec<u16> = (0..63)
        .filter(|block| in_block(*block) < 16 && *block != 62)
        .collect();
    assert_eq!(lost.len(), 1, "one block lost one peer: {lost:?}");
}

#[tokio::test(start_paused = true)]
async fn a_full_table_of_peers_the_node_dialled_takes_nobody_that_named_itself() {
    let accept = acceptance(options());
    for block in 0..62 {
        for last in 1..=16 {
            accept.repository.set(held(block, last, true));
        }
    }
    for last in 1..=8 {
        accept.repository.set(held(62, last, true));
    }
    let newcomer = "2001:db8:100::1";
    accept
        .processor
        .validate_and_accept(candidate(newcomer), PLAIN)
        .await;
    assert!(!accept.repository.has(ip(newcomer)));
    assert_eq!(accept.repository.len(), MAX_PEERS);
}

#[tokio::test(start_paused = true)]
async fn a_peer_the_node_dials_takes_the_place_of_one_that_named_itself_in_a_full_table() {
    let accept = acceptance(options());
    for block in 0..u16::try_from(MAX_PEERS).unwrap() {
        accept.repository.set(held(block, 1, false));
    }
    let dialled = AcceptOptions {
        dialled: true,
        ..PLAIN
    };
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), dialled)
        .await;
    assert!(accept.repository.has(ip("192.0.2.1")));
    assert_eq!(accept.repository.len(), MAX_PEERS);
    // A peer that only names itself finds every block as small as the newcomer's: nothing to take.
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.77"), PLAIN)
        .await;
    assert!(!accept.repository.has(ip("192.0.2.77")));
}

#[tokio::test(start_paused = true)]
async fn a_peer_with_a_violation_is_not_accepted_again_within_its_window() {
    let accept = acceptance(options());
    let violator = peer(1);
    violator.with(|peer| peer.add_violation(START_MS));
    accept.repository.set(violator.clone());
    // Known, with a violation: not pinged through acceptance.
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert!(accept.client.pinged().is_empty());
    // Forgotten (a cleanse or three errors), then named again by discovery.
    accept.repository.forget(violator.ip());
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert!(!accept.repository.has(violator.ip()));
    // After the 600 s window it is accepted again.
    accept.clock.advance(600_001);
    accept
        .processor
        .validate_and_accept(candidate("192.0.2.1"), PLAIN)
        .await;
    assert!(accept.repository.has(violator.ip()));
    assert_eq!(accept.events.all(), [Event::PeerAdded]);
}

#[tokio::test(start_paused = true)]
async fn the_real_address_rules_process_and_refuse_addresses() {
    let processor = |allow_private| {
        PeerProcessor::new(ProcessorParts {
            client: Arc::new(Client::default()),
            rules: Arc::new(heartwood_p2p::utils::rules::Rules::new(100, 25)),
            repository: Arc::new(PeerRepository::new()),
            events: Arc::new(Events::default()),
            options: Arc::new(P2pOptions {
                allow_private_ip_ranges: allow_private,
                max_same_subnet_peers: 1,
                ..options()
            }),
            interfaces: vec![IpAddr::from(OWN)],
            clock: Arc::new(ManualClock::new(START_MS)),
        })
    };
    let strict = processor(false);
    let valid = |processor: &PeerProcessor<Client, _>, address: &str| {
        let mut peer = candidate(address);
        (processor.validate_peer_ip(&mut peer, PLAIN), peer.ip)
    };
    // Unicast addresses (not the documentation ranges, which ipaddr.js calls reserved; 3fff::/20
    // is newer than its tables).
    assert_eq!(
        valid(&strict, "::ffff:11.22.33.44"),
        (true, "11.22.33.44".to_owned())
    );
    assert!(valid(&strict, "3fff::1").0);
    let refused = [
        "127.0.0.1",
        "10.0.0.1",
        "0.0.0.0",
        "::1",
        "192.0.2.1",
        "2001:db8::1",
        "198.51.100.200",
        "no address",
    ];
    for address in refused {
        assert!(!valid(&strict, address).0, "{address}");
    }
    let private = processor(true);
    assert!(valid(&private, "10.0.0.1").0);
    assert!(!valid(&private, "127.0.0.1").0);
}
