//! The bans by node id and by subnet, the scoring of a source by all its keys, and the caps on a
//! subnet's connections and handshakes, without TLS: the ban hammer and the caps on their own,
//! then the server over `ws://`. The same keys over TLS are in `limits_wss.rs`.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::IpAddr;
use std::time::Duration;

use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::ban_hammer::{BanHammer, SWEEP_AT, SYNC_GRACE_MS};
use heartwood_p2p::server::caps::{CapRefusal, InboundCaps, SubnetLimits, TotalLimit};
use heartwood_p2p::server::seams::{ServerRefusal, SessionId};
use heartwood_p2p::server::session::SessionEnd;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p_wire::RouteId;
use server_support::*;
use tokio::time::sleep;

const SYNCED: i64 = START_MS - SYNC_GRACE_MS;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn node(n: u8) -> [u8; 32] {
    [n; 32]
}

/// An address of the /24 number `n`, none of the peers' of the tests.
fn far_block(n: u8) -> IpAddr {
    IpAddr::from([198, 51, n, 1])
}

/// An address of another /24 than the peers' of the tests.
fn far(last: u8) -> IpAddr {
    IpAddr::from([198, 51, 100, last])
}

#[test]
fn a_ban_of_a_session_bans_its_address_and_the_node_id_its_handshake_verified() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.opened(peer(2), SessionId(1));
    bans.identified(SessionId(1), node(7));
    assert_eq!(bans.node_of(SessionId(1)), Some(node(7)));
    bans.ban_session(peer(2), SessionId(1), "Rate limit exceeded", START_MS);
    assert!(bans.is_banned(peer(2), START_MS));
    assert!(bans.node_banned(node(7), START_MS));
    assert_eq!(
        bans.node_reason(node(7)).as_deref(),
        Some("Rate limit exceeded")
    );
    // Another node at the same address is banned by the address, not by its id; the same node
    // at another address by its id.
    assert!(!bans.node_banned(node(8), START_MS));
    assert!(!bans.is_banned(peer(3), START_MS));
    // A socket that verified no key bans its address alone.
    bans.opened(peer(4), SessionId(2));
    bans.ban_session(peer(4), SessionId(2), "Validation failed", START_MS);
    assert!(bans.is_banned(peer(4), START_MS));
    // The ban ends with its time, on each key, and the first reason is kept on renewal.
    bans.ban_node_id(node(7), "Another reason", START_MS + 5_000);
    assert!(bans.node_banned(node(7), START_MS + 14_999));
    assert_eq!(
        bans.node_reason(node(7)).as_deref(),
        Some("Rate limit exceeded")
    );
    assert!(!bans.node_banned(node(7), START_MS + 15_000));
    assert_eq!(bans.node_reason(node(7)), None);
}

#[test]
fn a_socket_that_closes_into_a_ban_takes_its_node_id_with_it_and_forgets_the_id() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.opened(peer(2), SessionId(1));
    bans.identified(SessionId(1), node(7));
    let end = SessionEnd::Terminated {
        reason: "Malicious ping frame received".to_owned(),
    };
    bans.closed(peer(2), SessionId(1), &end, START_MS, Some(SYNCED));
    assert!(bans.is_banned(peer(2), START_MS) && bans.node_banned(node(7), START_MS));
    assert_eq!(bans.node_of(SessionId(1)), None);
    // A socket that closes without a ban leaves no id behind and bans no id.
    bans.opened(peer(3), SessionId(2));
    bans.identified(SessionId(2), node(8));
    bans.closed(peer(3), SessionId(2), &SessionEnd::Closed, START_MS, None);
    assert_eq!(bans.node_of(SessionId(2)), None);
    assert!(!bans.node_banned(node(8), START_MS));
    // After the sync a handshake that failed bans, with its node id when it got that far.
    bans.opened(peer(4), SessionId(3));
    bans.identified(SessionId(3), node(9));
    bans.closed(
        peer(4),
        SessionId(3),
        &SessionEnd::Handshake,
        START_MS,
        Some(SYNCED),
    );
    assert_eq!(
        bans.node_reason(node(9)).as_deref(),
        Some("Failed to complete websocket handshake")
    );
}

#[test]
fn the_forger_is_banned_on_no_key_and_a_ban_time_of_0_bans_nobody() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.opened(FORGER, SessionId(1));
    bans.identified(SessionId(1), node(1));
    bans.ban_session(FORGER, SessionId(1), "Rate limit exceeded", START_MS);
    assert!(!bans.is_banned(FORGER, START_MS) && !bans.node_banned(node(1), START_MS));
    // The forger is admitted even when its subnet is banned.
    bans.ban_subnet(peer(2), "Too many invalid signatures", START_MS);
    assert!(bans.is_banned(peer(2), START_MS) && bans.is_banned(peer(3), START_MS));
    assert!(
        !bans.is_banned(FORGER, START_MS),
        "the forger shares the /24"
    );
    let off = BanHammer::new(0, Vec::new());
    off.ban_node_id(node(1), "x", START_MS);
    off.ban_subnet(peer(2), "x", START_MS);
    assert!(!off.node_banned(node(1), START_MS) && !off.is_banned(peer(2), START_MS));
}

#[test]
fn a_subnet_ban_refuses_every_address_of_the_block_and_no_other() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.ban_subnet(far(9), "Too many invalid signatures", START_MS);
    assert!(bans.is_banned(far(1), START_MS) && bans.is_banned(far(254), START_MS));
    assert!(bans.is_banned("::ffff:198.51.100.77".parse().unwrap(), START_MS));
    assert!(!bans.is_banned(IpAddr::from([198, 51, 101, 1]), START_MS));
    assert_eq!(
        bans.reason(far(1)).as_deref(),
        Some("Too many invalid signatures")
    );
    // An address of the block keeps its own reason when it has one.
    bans.ban(far(2), "Rate limit exceeded", START_MS);
    assert_eq!(bans.reason(far(2)).as_deref(), Some("Rate limit exceeded"));
    // The ban ends with its time.
    assert!(!bans.is_banned(far(1), START_MS + 10_000));
    // IPv6: the /64.
    let six = |text: &str| text.parse::<IpAddr>().unwrap();
    bans.ban_subnet(six("2001:db8:1:2::5"), "x", START_MS);
    assert!(bans.is_banned(six("2001:db8:1:2:ffff::1"), START_MS));
    assert!(!bans.is_banned(six("2001:db8:1:3::1"), START_MS));
}

#[test]
fn a_ban_of_an_ipv6_address_is_a_ban_of_its_64_and_a_ban_of_an_ipv4_address_is_not_of_its_24() {
    let six = |text: &str| text.parse::<IpAddr>().unwrap();
    let bans = BanHammer::new(10, vec![FORGER, six("2001:db8:9:9::7")]);
    bans.ban(six("2001:db8:1:2::5"), "Rate limit exceeded", START_MS);
    // A holder of the /64 moves to another of its addresses: still banned, with the first reason.
    assert!(bans.is_banned(six("2001:db8:1:2:abcd:ef01:2345:6789"), START_MS));
    assert_eq!(
        bans.reason(six("2001:db8:1:2::99")).as_deref(),
        Some("Rate limit exceeded")
    );
    // The neighbouring /64 and the /48 around it are not.
    assert!(!bans.is_banned(six("2001:db8:1:3::5"), START_MS));
    assert!(!bans.is_banned(six("2001:db8:1::5"), START_MS));
    assert!(!bans.is_banned(six("2001:db8:1:2:abcd:ef01:2345:6789"), START_MS + 10_000));
    // An IPv4 address is banned alone.
    bans.ban(far(7), "Rate limit exceeded", START_MS);
    assert!(bans.is_banned(far(7), START_MS) && !bans.is_banned(far(8), START_MS));
    // The forger, whatever its form of address, bans nothing on any key.
    bans.ban(six("2001:db8:9:9::7"), "Rate limit exceeded", START_MS);
    assert!(!bans.is_banned(six("2001:db8:9:9::8"), START_MS));
    // A socket that closes into a ban of an IPv6 address bans its /64 too.
    bans.opened(six("2001:db8:5:5::1"), SessionId(1));
    let end = SessionEnd::Terminated {
        reason: "Malicious ping frame received".to_owned(),
    };
    bans.closed(
        six("2001:db8:5:5::1"),
        SessionId(1),
        &end,
        START_MS,
        Some(SYNCED),
    );
    assert!(bans.is_banned(six("2001:db8:5:5::2"), START_MS));
}

#[test]
fn connect_ban_expiry_and_close_of_the_same_ids_from_many_threads_leave_no_session_behind() {
    use std::sync::Arc;
    let bans = Arc::new(BanHammer::new(1, vec![FORGER]));
    let end = SessionEnd::Terminated {
        reason: "Malicious ping frame received".to_owned(),
    };
    let threads: Vec<_> = (0..8_u64)
        .map(|t| {
            let (bans, end) = (Arc::clone(&bans), end.clone());
            std::thread::spawn(move || {
                for n in 0..1_500_u64 {
                    // Eight threads share four addresses and four node ids, one session each time.
                    let session = SessionId(t * 10_000 + n + 1);
                    let (ip, id) = (peer(2 + u8::try_from(n % 4).unwrap()), node((n % 4) as u8));
                    let now = START_MS + i64::try_from(n).unwrap() * 37;
                    bans.opened(ip, session);
                    bans.identified(session, id);
                    let _ = (bans.is_banned(ip, now), bans.node_banned(id, now));
                    match n % 3 {
                        0 => bans.ban_session(ip, session, "Rate limit exceeded", now),
                        1 => bans.ban_node_id(id, "Validation failed", now),
                        _ => {}
                    }
                    bans.closed(ip, session, &end, now, Some(SYNCED));
                    assert_eq!(bans.node_of(session), None, "a closed session keeps no id");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    // Whatever the order, the books agree once everything has closed and the bans have run out.
    let later = START_MS + 1_000_000;
    for n in 0..4_u8 {
        assert!(!bans.is_banned(peer(2 + n), later) && !bans.node_banned(node(n), later));
    }
}

#[test]
fn the_lists_of_node_and_subnet_bans_are_swept_like_the_addresses() {
    let bans = BanHammer::new(10, vec![FORGER]);
    let listed = u32::try_from(SWEEP_AT).unwrap();
    let id = |n: u32| {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    };
    for n in 0..listed {
        bans.ban_node_id(id(n), "x", START_MS);
    }
    bans.ban_node_id(id(listed), "x", START_MS + 10_000);
    assert_eq!(
        bans.node_reason(id(0)),
        None,
        "an expired ban went with the sweep"
    );
    assert!(bans.node_reason(id(listed)).is_some());
}

#[test]
fn the_caps_hold_a_subnet_to_its_connections_and_its_handshakes() {
    let limits = SubnetLimits {
        connections: 3,
        handshakes: 2,
        ..SubnetLimits::default()
    };
    let caps = InboundCaps::with_limits(256, limits);
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(2)), Ok(()));
    assert_eq!(caps.admit_limited(far(3)), Err(CapRefusal::Handshakes));
    // A handshake that finished makes room for another; the connection stays counted.
    caps.handshaken(far(1));
    assert_eq!(caps.admit_limited(far(3)), Ok(()));
    caps.handshaken(far(2));
    assert_eq!(caps.admit_limited(far(4)), Err(CapRefusal::Connections));
    // Another block is not held to this one's numbers.
    assert_eq!(caps.admit_limited(IpAddr::from([198, 51, 101, 1])), Ok(()));
    // A closed socket makes room.
    caps.handshaken(far(3));
    caps.release(far(1));
    assert_eq!(caps.admit_limited(far(4)), Ok(()));
    // The cap on addresses is still the first to refuse.
    let narrow = InboundCaps::with_limits(1, limits);
    assert_eq!(narrow.admit_limited(far(1)), Ok(()));
    assert_eq!(narrow.admit_limited(far(2)), Err(CapRefusal::Addresses));
    // The cap on addresses alone (the forger's way in) counts no handshake.
    assert!(narrow.admit(far(1)));
}

#[test]
fn the_forgers_address_is_admitted_whatever_its_block_holds_and_takes_its_place_in_it() {
    let limits = SubnetLimits {
        connections: 2,
        handshakes: 1,
        ..SubnetLimits::default()
    };
    let caps = InboundCaps::with_limits(2, limits);
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    caps.handshaken(far(1));
    assert_eq!(caps.admit_limited(far(2)), Ok(()));
    caps.handshaken(far(2));
    // The block is at its two addresses and its two sockets: a stranger is refused, the forger is not.
    assert_eq!(caps.admit_limited(far(3)), Err(CapRefusal::Addresses));
    caps.admit_forger(far(200));
    caps.admit_forger(far(200));
    // The forger's sockets are counted: the block is as full as before for the next stranger, and
    // its release makes the places it held free again.
    assert_eq!(caps.admit_limited(far(3)), Err(CapRefusal::Addresses));
    caps.release(far(1));
    assert_eq!(caps.admit_limited(far(3)), Err(CapRefusal::Addresses));
    caps.release(far(200));
    caps.release(far(200));
    assert_eq!(caps.admit_limited(far(3)), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn the_server_takes_the_forger_when_its_block_holds_the_most_addresses() {
    let bench = Bench::with(ServerOptions {
        max_same_subnet_peers: 2,
        ..options()
    })
    .await;
    let first = bench.raw(peer(2)).await;
    let second = bench.raw(peer(3)).await;
    assert!(first.is_some() && second.is_some());
    assert!(bench.raw(peer(4)).await.is_none(), "a third address");
    assert!(
        bench.raw(FORGER).await.is_some(),
        "the forger shares the block and is not held to its cap"
    );
}

#[test]
fn an_ipv6_block_is_a_48_and_its_addresses_are_capped_like_a_24s() {
    let six = |text: &str| -> IpAddr { text.parse().unwrap() };
    let caps = InboundCaps::with_limits(2, SubnetLimits::default());
    // Three addresses of one /48 (in two /64s): the third is over the cap on addresses.
    assert_eq!(caps.admit_limited(six("2001:db8:1:1::1")), Ok(()));
    assert_eq!(caps.admit_limited(six("2001:db8:1:2::1")), Ok(()));
    assert_eq!(
        caps.admit_limited(six("2001:db8:1:3::1")),
        Err(CapRefusal::Addresses)
    );
    // Another /48 is another block.
    assert_eq!(caps.admit_limited(six("2001:db8:2::1")), Ok(()));
    // An address already in the block may hold more sockets, up to its own cap.
    assert_eq!(caps.admit_limited(six("2001:db8:1:1::1")), Ok(()));
}

#[test]
fn the_caps_hold_an_address_to_its_sockets_and_the_forger_is_not_held() {
    let limits = SubnetLimits {
        per_address: 2,
        ..SubnetLimits::default()
    };
    let caps = InboundCaps::with_limits(256, limits);
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(1)), Err(CapRefusal::PerAddress));
    // Another address of the block is held to its own two, and a release makes room.
    assert_eq!(caps.admit_limited(far(2)), Ok(()));
    caps.release(far(1));
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    // The forger's address is counted and never refused, as many links as it holds.
    for _ in 0..10 {
        caps.admit_forger(far(200));
    }
}

#[tokio::test(start_paused = true)]
async fn the_server_holds_an_address_to_its_sockets_and_not_the_forger() {
    let bench = Bench::with(ServerOptions {
        max_address_connections: 8,
        ..options()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(bench.raw(peer(2)).await.expect("a socket within the cap"));
    }
    assert!(bench.raw(peer(2)).await.is_none(), "the ninth socket");
    assert!(
        bench.raw(peer(3)).await.is_some(),
        "another address of the block"
    );
    for _ in 0..10 {
        held.push(bench.raw(FORGER).await.expect("the forger's link"));
    }
    drop(held.remove(0));
    sleep(ms(10)).await;
    assert!(
        bench.raw(peer(2)).await.is_some(),
        "a closed socket makes room"
    );
}

#[test]
fn the_caps_hold_all_sockets_to_a_total_and_keep_a_share_for_known_peers() {
    let total = TotalLimit {
        connections: 4,
        reserved: 2,
    };
    let caps = InboundCaps::with_limits(256, SubnetLimits::default()).with_total(total);
    // Strangers of four different blocks: two sockets, the rest is kept.
    let block = |n: u8| IpAddr::from([198, 51, n, 1]);
    assert_eq!(caps.admit_limited(block(1)), Ok(()));
    assert_eq!(caps.admit_limited(block(2)), Ok(()));
    assert_eq!(caps.admit_limited(block(3)), Err(CapRefusal::Total));
    // The addresses of known peers use the kept room, up to the limit.
    assert_eq!(caps.admit_known(block(4)), Ok(()));
    assert_eq!(caps.admit_known(block(5)), Ok(()));
    assert_eq!(caps.admit_known(block(6)), Err(CapRefusal::Total));
    // The forger is counted and never refused.
    caps.admit_forger(block(7));
    // A closed socket makes room again, for a known peer first.
    caps.release(block(1));
    caps.release(block(2));
    caps.release(block(4));
    assert_eq!(caps.admit_limited(block(3)), Err(CapRefusal::Total));
    caps.release(block(5));
    assert_eq!(caps.admit_limited(block(3)), Ok(()));
    // The default of the options is the default of the limit.
    let options = heartwood_p2p::P2pOptions::default();
    let default = TotalLimit::default();
    assert_eq!(
        (
            options.max_inbound_connections,
            options.reserved_inbound_connections
        ),
        (default.connections, default.reserved)
    );
}

#[test]
fn only_an_attempt_every_other_cap_admits_waits_for_room_and_waiters_count_as_sockets() {
    let limits = SubnetLimits {
        per_address: 3,
        handshakes: 5,
        ..SubnetLimits::default()
    };
    let total = TotalLimit {
        connections: 2,
        reserved: 0,
    };
    let caps = InboundCaps::with_limits(2, limits).with_total(total);
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far_block(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(1)), Err(CapRefusal::Total));
    // The address holds one socket and may hold three: two attempts may wait, the third may not.
    let first = caps.wait_for_room(far(1)).expect("within its cap");
    let second = caps.wait_for_room(far(1)).expect("within its cap");
    assert_eq!((first.in_subnet(), second.in_subnet()), (1, 2));
    assert_eq!(
        caps.wait_for_room(far(1)).map(|_| ()),
        Err(CapRefusal::PerAddress)
    );
    // A waiting address counts toward its subnet's addresses: the third address finds no room.
    let other = caps.wait_for_room(far(2)).expect("a second address");
    assert_eq!(
        caps.wait_for_room(far(3)).map(|_| ()),
        Err(CapRefusal::Addresses)
    );
    // And the waiters count toward the subnet's handshakes: one in its handshake and three waiting.
    let more = caps.wait_for_room(far(2)).expect("four of five");
    assert_eq!(
        caps.wait_for_room(far(2)).map(|_| ()),
        Err(CapRefusal::Handshakes)
    );
    // An attempt that stops waiting makes room for another.
    drop(first);
    assert_eq!(caps.wait_for_room(far(1)).map(|_| ()), Ok(()));
    drop((second, other, more));
    // Nothing is left waiting: the subnet holds its one socket again, and a release empties it.
    caps.handshaken(far(1));
    caps.release(far(1));
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn the_server_holds_sockets_from_many_subnets_to_a_total() {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 4,
        reserved_inbound_connections: 2,
        ..options()
    })
    .await;
    let mut held = Vec::new();
    for n in 1..=2 {
        held.push(bench.raw(far_block(n)).await.expect("within the total"));
    }
    assert!(
        bench.raw(far_block(3)).await.is_none(),
        "the rest of the total is kept"
    );
    bench.fakes.peers.trust(far_block(4));
    held.push(bench.raw(far_block(4)).await.expect("a known peer"));
    assert!(bench.raw(far_block(3)).await.is_none(), "still a stranger");
    held.push(bench.raw(FORGER).await.expect("the forger's link"));
    drop(held.remove(0));
    sleep(ms(10)).await;
    assert!(bench.raw(far_block(3)).await.is_none(), "the total is full");
    // Two sockets are left, and a stranger may use the total only up to the part not kept.
    drop(held.remove(0));
    sleep(ms(10)).await;
    assert!(
        bench.raw(far_block(3)).await.is_none(),
        "kept for known peers"
    );
    drop(held.remove(0));
    sleep(ms(10)).await;
    assert!(bench.raw(far_block(3)).await.is_some(), "room again");
}

#[test]
fn the_defaults_of_the_subnet_limits_are_those_of_the_options() {
    let options = heartwood_p2p::P2pOptions::default();
    let limits = SubnetLimits::default();
    assert_eq!(
        (
            options.max_subnet_connections,
            options.max_subnet_handshakes
        ),
        (limits.connections, limits.handshakes)
    );
    assert_eq!((limits.connections, limits.handshakes), (256, 32));
    assert_eq!(limits.per_address, 8);
    assert_eq!(options.max_address_connections, limits.per_address);
    let server = ServerOptions::from_p2p(&options);
    assert_eq!(
        (server.max_subnet_connections, server.max_subnet_handshakes),
        (256, 32)
    );
}

#[tokio::test(start_paused = true)]
async fn the_server_drops_a_connection_over_its_subnets_handshake_cap_and_takes_the_forger() {
    let bench = Bench::with(ServerOptions {
        max_subnet_handshakes: 2,
        ..options()
    })
    .await;
    // Two connections that say nothing hold the block's two handshakes.
    let held: Vec<_> = (2..=3).map(|n| open_silent(&bench, peer(n))).collect();
    sleep(ms(10)).await;
    let (mut third, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(4));
    assert!(
        closed_by_server(&mut third).await,
        "the third handshake of the /24"
    );
    // Another block, and the forger inside this one, are admitted.
    assert!(bench.raw(far(1)).await.is_some());
    assert!(bench.raw(FORGER).await.is_some());
    // The forger's handshake ended without freeing a place of the block's: it never held one.
    let (mut fourth, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(5));
    assert!(
        closed_by_server(&mut fourth).await,
        "the forger's handshake freed no place"
    );
    // A handshake that ends makes room.
    drop(held);
    sleep(ms(10)).await;
    assert!(bench.raw(peer(4)).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn the_server_drops_a_connection_over_its_subnets_connection_cap() {
    let bench = Bench::with(ServerOptions {
        max_subnet_connections: 2,
        ..options()
    })
    .await;
    let first = bench.raw(peer(2)).await;
    let second = bench.raw(peer(3)).await;
    assert!(first.is_some() && second.is_some());
    assert!(
        bench.raw(peer(4)).await.is_none(),
        "the third socket of the /24"
    );
    assert!(bench.raw(far(1)).await.is_some());
    assert!(
        bench.raw(FORGER).await.is_some(),
        "the forger is not counted"
    );
    drop(first);
    sleep(ms(10)).await;
    assert!(bench.raw(peer(4)).await.is_some());
}

fn open_silent(bench: &Bench, ip: IpAddr) -> tokio::io::DuplexStream {
    let (client, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), ip);
    client
}

/// Whether the server closes `client` within a moment, having said nothing.
async fn closed_by_server(client: &mut tokio::io::DuplexStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(ms(50), client.read(&mut byte)).await;
    matches!(read, Ok(Ok(0)))
}

#[tokio::test(start_paused = true)]
async fn a_refusal_that_bans_the_subnet_refuses_its_other_addresses_at_accept_time() {
    let bench = Bench::new().await;
    let refusal = ServerRefusal::new(403, "Too many invalid signatures").banning_subnet();
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Refuse(refusal));
    let session = bench.session(far(5)).await;
    let _ = session
        .request(RouteId::GetStatus, status_request(VERSION), ms(5_000), 0)
        .await;
    sleep(ms(10)).await;
    assert!(
        bench.raw(far(5)).await.is_none(),
        "its own address is banned"
    );
    assert!(
        bench.raw(far(6)).await.is_none(),
        "so is the rest of its /24"
    );
    assert_eq!(
        bench.server.ban_reason(far(6)).as_deref(),
        Some("Too many invalid signatures")
    );
    assert!(bench.raw(IpAddr::from([198, 51, 101, 1])).await.is_some());
    // The ban is as long as the others.
    bench.fakes.clock.advance(10_000);
    assert!(bench.raw(far(6)).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_sanctioning_refusal_without_the_subnet_flag_bans_the_address_alone() {
    let bench = Bench::new().await;
    let refusal = ServerRefusal::new(403, "Too many invalid signatures").sanctioning();
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Refuse(refusal));
    let session = bench.session(far(5)).await;
    let _ = session
        .request(RouteId::GetStatus, status_request(VERSION), ms(5_000), 0)
        .await;
    sleep(ms(10)).await;
    assert!(bench.raw(far(5)).await.is_none());
    assert!(bench.raw(far(6)).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_refusal_of_a_handler_is_scored_and_bans_nobody_at_the_first() {
    let bench = Bench::new().await;
    let refusal = ServerRefusal::new(403, "Too many invalid signatures");
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Refuse(refusal));
    let session = bench.session(far(5)).await;
    let _ = session
        .request(RouteId::GetStatus, status_request(VERSION), ms(5_000), 0)
        .await;
    sleep(ms(10)).await;
    assert!(
        bench.raw(far(5)).await.is_some(),
        "one refusal is 25 of 100"
    );
    assert_eq!(bench.server.ban_reason(far(5)), None);
}

/// Whether the server reported a socket of `ip` closed.
fn closed_socket_of(bench: &Bench, ip: IpAddr) -> bool {
    let events = bench.fakes.events.events();
    events.iter().any(|(_, from, open)| *from == ip && !*open)
}

#[tokio::test(start_paused = true)]
async fn a_full_stranger_pool_makes_room_for_a_new_address() {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 5,
        reserved_inbound_connections: 1,
        ..options()
    })
    .await;
    // Four sockets of strangers fill the part of the total they may use: three from one /24, the
    // last one from another.
    let mut held = Vec::new();
    for ip in [peer(2), peer(3), peer(4), far_block(1)] {
        held.push(bench.raw(ip).await.expect("within the total"));
    }
    // An address of a third /24 is admitted: the newest socket of the /24 that holds the most
    // goes, and no other.
    held.push(bench.raw(far_block(2)).await.expect("makes room"));
    sleep(ms(10)).await;
    assert!(closed_socket_of(&bench, peer(4)));
    for kept in [peer(2), peer(3), far_block(1), far_block(2)] {
        assert!(!closed_socket_of(&bench, kept), "{kept}");
    }
    // The /24 that held three holds two and still more than a /24 with none.
    held.push(bench.raw(far_block(3)).await.expect("makes room again"));
    sleep(ms(10)).await;
    assert!(closed_socket_of(&bench, peer(3)));
    assert!(!closed_socket_of(&bench, peer(2)));
    // Every /24 holds one now: a new address takes nothing from any of them.
    assert!(bench.raw(far_block(4)).await.is_none(), "an even pool");
    assert!(
        bench.raw(IpAddr::from([198, 51, 2, 2])).await.is_none(),
        "a /24 that holds as many as the biggest takes nothing"
    );
    assert!(!closed_socket_of(&bench, peer(2)));
}

/// Whether the server has already closed `client`, without waiting.
fn already_closed(client: &mut tokio::io::DuplexStream) -> bool {
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    matches!(client.read(&mut byte).now_or_never(), Some(Ok(0)))
}

#[tokio::test(start_paused = true)]
async fn a_burst_from_one_address_evicts_no_more_sockets_than_the_address_may_hold() {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 31,
        reserved_inbound_connections: 1,
        ..options()
    })
    .await;
    // Thirty strangers' sockets of one /24 fill the part of the total strangers may use.
    let mut held = Vec::new();
    for last in 2..=31 {
        held.push(bench.raw(peer(last)).await.expect("within the total"));
    }
    // One address of another /24 opens fifty sockets at once and says nothing on any of them.
    let mut burst: Vec<_> = (0..50).map(|_| open_silent(&bench, far(9))).collect();
    sleep(ms(1_000)).await;
    let events = bench.fakes.events.events();
    let evicted = events
        .iter()
        .filter(|(_, from, open)| !*open && *from != far(9))
        .count();
    let admitted: usize = (burst.iter_mut())
        .map(|client| usize::from(!already_closed(client)))
        .sum();
    // The address may hold eight sockets: an attempt that would be refused anyway takes no place.
    assert!(admitted >= 1, "the address still finds room");
    assert!(admitted <= 8, "{admitted} sockets of one address");
    assert!(
        evicted <= admitted,
        "{evicted} sockets evicted for {admitted} admitted"
    );
}

/// A raw client from `ip` whose connection the server serves on a runtime of its own, on a thread
/// of its own, so that newcomers wait and ask at the same moment as the sockets that close for
/// them: whether the server admitted it.
fn newcomer_on_a_thread(bench: &Bench, ip: IpAddr) -> std::thread::JoinHandle<bool> {
    let server = std::sync::Arc::clone(&bench.server);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async move {
            let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
            server.accept(Box::new(served), ip);
            let raw = Raw::open(client).await;
            // The runtime serves the connection until every newcomer had its time.
            sleep(ms(700)).await;
            raw.is_some()
        })
    })
}

/// Four addresses, each alone in its /24, arrive at once at a pool that one /24 fills: how many
/// of them are admitted, and how many sockets of the full /24 are closed.
async fn four_newcomers_at_a_full_pool() -> (usize, usize) {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 31,
        reserved_inbound_connections: 1,
        ..options()
    })
    .await;
    let mut held = Vec::new();
    for last in 2..=31 {
        held.push(bench.raw(peer(last)).await.expect("within the total"));
    }
    let newcomers: Vec<_> = (1..=4)
        .map(|n| newcomer_on_a_thread(&bench, far_block(n)))
        .collect();
    sleep(ms(900)).await;
    let admitted = (newcomers.into_iter())
        .filter(|newcomer| newcomer.is_finished())
        .map(|newcomer| usize::from(newcomer.join().expect("the newcomer's thread")))
        .sum();
    let events = bench.fakes.events.events();
    let evicted = (events.iter())
        .filter(|(_, from, open)| !*open && (2..=31).any(|last| *from == peer(last)))
        .count();
    (admitted, evicted)
}

#[tokio::test]
async fn newcomers_that_arrive_together_each_get_the_place_made_for_them() {
    // The first socket that ends wakes every newcomer that waits; one that finds no room yet must
    // wait for the socket closed for it, not be refused while that socket closes.
    let mut runs = Vec::new();
    for _ in 0..10 {
        runs.push(four_newcomers_at_a_full_pool().await);
    }
    let for_nobody: usize = (runs.iter())
        .map(|(admitted, evicted)| evicted.saturating_sub(*admitted))
        .sum();
    assert_eq!(for_nobody, 0, "(admitted, evicted) per run: {runs:?}");
}

#[tokio::test(start_paused = true)]
async fn the_reserved_room_is_not_given_to_an_address_learned_from_a_call() {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 3,
        reserved_inbound_connections: 1,
        ..options()
    })
    .await;
    let mut held = Vec::new();
    for ip in [peer(2), peer(3)] {
        held.push(bench.raw(ip).await.expect("within the total"));
    }
    // An address that named itself in a request is known as a peer, and is a stranger: it takes no
    // room of the reserve, and finds room by taking the newest socket of the biggest /24.
    bench.fakes.peers.know(far_block(1));
    held.push(
        bench
            .raw(far_block(1))
            .await
            .expect("admitted as a stranger"),
    );
    sleep(ms(10)).await;
    assert!(
        closed_socket_of(&bench, peer(3)),
        "it took a stranger's place"
    );
    // A seed, or a peer the node dialled, has the reserve, and takes nobody's place.
    bench.fakes.peers.trust(far_block(2));
    held.push(bench.raw(far_block(2)).await.expect("the reserve"));
    sleep(ms(10)).await;
    assert!(!closed_socket_of(&bench, peer(2)));
    assert!(!closed_socket_of(&bench, far_block(1)));
}

#[test]
fn addresses_of_one_64_share_the_per_address_socket_cap() {
    let limits = SubnetLimits {
        per_address: 2,
        ..SubnetLimits::default()
    };
    let caps = InboundCaps::with_limits(256, limits);
    let v6 = |last: u16| IpAddr::from([0x2001, 0xdb8, 1, 2, 0, 0, 0, last]);
    assert_eq!(caps.admit_limited(v6(1)), Ok(()));
    assert_eq!(caps.admit_limited(v6(2)), Ok(()));
    assert_eq!(caps.admit_limited(v6(3)), Err(CapRefusal::PerAddress));
    // The /64 is one address: it counts once toward the addresses of its /48.
    let other = IpAddr::from([0x2001, 0xdb8, 1, 3, 0, 0, 0, 1]);
    assert_eq!(caps.admit_limited(other), Ok(()));
    // A closed socket of any address of the /64 makes room for the /64.
    caps.release(v6(1));
    assert_eq!(caps.admit_limited(v6(4)), Ok(()));
    // An IPv4 address is held by itself, as before.
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(1)), Ok(()));
    assert_eq!(caps.admit_limited(far(1)), Err(CapRefusal::PerAddress));
}
