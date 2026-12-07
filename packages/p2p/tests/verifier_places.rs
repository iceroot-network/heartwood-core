//! The places of the segment fetches with ordinary peers: a place that comes late, the subnet
//! cap for IPv6 and IPv4-mapped addresses, a cancelled verification, a wait on this side past the
//! grace.
#![cfg(all(feature = "node", feature = "difftest"))]
mod chain_support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use chain_support::*;
use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::ManualClock;
use heartwood_p2p::download::DownloadedBlock;
use heartwood_p2p::errors::VerificationStopped;
use heartwood_p2p::peer::{Peer, SharedPeer};
use heartwood_p2p::seams::{Deadline, VerifierLink};
use heartwood_p2p::verifier::{Outcome, PeerVerifier, SEGMENT_PER_SUBNET};
use heartwood_p2p_wire::replies::CommonBlock;
use heartwood_primitives::mldsa;
use tokio::time::sleep;

fn verifier(node: TestChain) -> PeerVerifier {
    let node = Arc::new(node);
    PeerVerifier::new(
        node.clone(),
        node,
        Arc::new(ManualClock::new(1_800_000_000_000)),
    )
}

/// A link with a round trip: a request given less time than its round trip ends empty at the
/// time it was given (as the transport's does); `extra` is a wait on this side before the request.
struct Rtt<'a> {
    inner: &'a ServedPeer,
    rtt: Duration,
    extra: Duration,
}
impl VerifierLink for Rtt<'_> {
    async fn common_blocks(
        &self,
        p: &SharedPeer,
        ids: &[BlockId],
        t: Duration,
    ) -> Option<CommonBlock> {
        self.inner.common_blocks(p, ids, t).await
    }
    async fn blocks_after(
        &self,
        p: &SharedPeer,
        from: u32,
        limit: u32,
        t: Duration,
    ) -> Vec<DownloadedBlock> {
        sleep(self.extra).await;
        if self.rtt > t {
            sleep(t).await;
            return Vec::new();
        }
        sleep(self.rtt).await;
        self.inner.blocks_after(p, from, limit, t).await
    }
}

fn at(ip: IpAddr) -> SharedPeer {
    SharedPeer::new(Peer::new(ip, 4001))
}

#[tokio::test(start_paused = true)]
async fn an_honest_peer_that_gets_a_place_late_is_left_for_a_later_round() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let stalling = Behaviour {
        stall_fetch: true,
        ..Behaviour::default()
    };
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let stallers: Vec<_> = (0..4)
        .map(|_| ServedPeer::new(theirs.clone(), stalling))
        .collect();
    let honest = ServedPeer::new(theirs.clone(), Behaviour::default());
    let honest_link = Rtt {
        inner: &honest,
        rtt: Duration::from_millis(200),
        extra: Duration::ZERO,
    };
    let mut jobs = Vec::new();
    for (subnet, s) in (0_u8..).zip(&stallers) {
        let (v, c) = (&verifier, &claimed);
        jobs.push(Box::pin(async move {
            v.verify(
                s,
                &peer_in_subnet(subnet),
                c,
                Deadline::after(Duration::from_secs(30)),
            )
            .await
        })
            as std::pin::Pin<
                Box<dyn std::future::Future<Output = Outcome> + '_>,
            >);
    }
    let (v, c, h) = (&verifier, &claimed, &honest_link);
    jobs.push(Box::pin(async move {
        v.verify(
            h,
            &peer_in_subnet(50),
            c,
            Deadline::after(Duration::from_millis(5_050)),
        )
        .await
    }));
    let outcomes = futures_util::future::join_all(jobs).await;
    assert_eq!(
        outcomes[4],
        Outcome::Stopped(VerificationStopped::Later),
        "{outcomes:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_fast_honest_peer_that_gets_the_late_place_with_a_second_to_spare_verifies() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let stalling = Behaviour {
        stall_fetch: true,
        ..Behaviour::default()
    };
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let stallers: Vec<_> = (0..4)
        .map(|_| ServedPeer::new(theirs.clone(), stalling))
        .collect();
    let honest = ServedPeer::new(theirs.clone(), Behaviour::default());
    let honest_link = Rtt {
        inner: &honest,
        rtt: Duration::from_millis(10),
        extra: Duration::ZERO,
    };
    let mut jobs = Vec::new();
    for (subnet, s) in (0_u8..).zip(&stallers) {
        let (v, c) = (&verifier, &claimed);
        jobs.push(Box::pin(async move {
            v.verify(
                s,
                &peer_in_subnet(subnet),
                c,
                Deadline::after(Duration::from_secs(30)),
            )
            .await
        })
            as std::pin::Pin<
                Box<dyn std::future::Future<Output = Outcome> + '_>,
            >);
    }
    let (v, c, h) = (&verifier, &claimed, &honest_link);
    jobs.push(Box::pin(async move {
        v.verify(
            h,
            &peer_in_subnet(50),
            c,
            Deadline::after(Duration::from_millis(6_500)),
        )
        .await
    }));
    let outcomes = futures_util::future::join_all(jobs).await;
    assert!(matches!(outcomes[4], Outcome::Verified(_)), "{outcomes:?}");
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_48_cannot_hold_every_place() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let slow = Behaviour {
        delay: Duration::from_secs(1),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), slow);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let pings: Vec<_> = (1..=6u16)
        .map(|n| {
            let peer = at(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)));
            let (s, v, c) = (&served, &verifier, &claimed);
            async move {
                v.verify(s, &peer, c, Deadline::after(Duration::from_secs(60)))
                    .await
            }
        })
        .collect();
    let outcomes = futures_util::future::join_all(pings).await;
    let verified = outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Verified(_)))
        .count();
    assert_eq!(verified, 2, "{outcomes:?}");
    assert!(
        served.peak_fetches() <= SEGMENT_PER_SUBNET,
        "peak {}",
        served.peak_fetches()
    );
}

#[tokio::test(start_paused = true)]
async fn mapped_ipv4_in_one_24_cannot_hold_every_place() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let slow = Behaviour {
        delay: Duration::from_secs(1),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), slow);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let pings: Vec<_> = (1..=6u8)
        .map(|n| {
            let peer = at(IpAddr::V6(Ipv4Addr::new(10, 0, 7, n).to_ipv6_mapped()));
            let (s, v, c) = (&served, &verifier, &claimed);
            async move {
                v.verify(s, &peer, c, Deadline::after(Duration::from_secs(60)))
                    .await
            }
        })
        .collect();
    let outcomes = futures_util::future::join_all(pings).await;
    let verified = outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Verified(_)))
        .count();
    assert_eq!(verified, 2, "{outcomes:?}");
    assert!(
        served.peak_fetches() <= SEGMENT_PER_SUBNET,
        "peak {}",
        served.peak_fetches()
    );
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_verification_releases_its_claim_and_place() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let stalling = Behaviour {
        stall_fetch: true,
        ..Behaviour::default()
    };
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let s = ServedPeer::new(theirs.clone(), stalling);
    for n in 1..=6u8 {
        let peer = at(IpAddr::from([10, 0, 9, n]));
        let r = tokio::time::timeout(
            Duration::from_secs(1),
            verifier.verify(
                &s,
                &peer,
                &claimed,
                Deadline::after(Duration::from_secs(60)),
            ),
        )
        .await;
        assert!(r.is_err());
    }
    let ok = ServedPeer::new(theirs.clone(), Behaviour::default());
    let out = verifier
        .verify(
            &ok,
            &at(IpAddr::from([10, 0, 9, 99])),
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await;
    assert!(matches!(out, Outcome::Verified(_)), "{out:?}");
}

#[tokio::test(start_paused = true)]
async fn a_wait_on_this_side_past_the_grace_is_later() {
    mldsa::selftest::run().unwrap();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let s = ServedPeer::new(theirs.clone(), Behaviour::default());
    let link = Rtt {
        inner: &s,
        rtt: Duration::from_millis(10),
        extra: Duration::from_secs(7),
    };
    let out = verifier
        .verify(
            &link,
            &at(IpAddr::from([10, 0, 9, 1])),
            &claimed,
            Deadline::after(Duration::from_secs(30)),
        )
        .await;
    assert_eq!(out, Outcome::Stopped(VerificationStopped::Later), "{out:?}");
}
