//! The sanction of a peer whose chain conflicts with local finality (`docs/finality.md` section 7,
//! Conflicting peers), as the fork choice's claims drive it: the real connector, communicator,
//! verifier, sanctions and network monitor against the production server over real TLS on an
//! in-memory pipe, with a served chain of ID blocks.
//!
//! Every block is built with the production encoders and carries a real signature by the key of its
//! producer; nothing in a reply is changed after it was written. A peer that forks the node's chain
//! holds another real block at the heights above the fork point. The follower's step is what
//! `heartwood-blockchain`'s fork choice and follower do with the monitor's claims: a claim whose
//! common block lies below the finalized height (and is a fork of the node's tip) names its peer as
//! conflicting, and the follower tells the monitor.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::served_node::{ServedNode, connector, serve};
use chain_support::*;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::{NoEvents, OnlineSink};
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, MonitorParts, NetworkMonitor, Peer,
    PeerRepository, PeerVerifier, SharedPeer,
};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa;
use server_support::{START_MS, VERSION, options as server_options};

/// Where the served peer lives.
fn at(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

/// The address the servers see the client come from.
fn source() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

const PING: Duration = Duration::from_secs(30);

struct Online;

impl OnlineSink for Online {
    fn set_version(&self, _validator: Address, _round: u32, _version: String) {}
}

struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
}

type Client = Communicator<Connector, PeerVerifier, Rules>;
type Monitor = NetworkMonitor<Client, NoAcceptor, Rules>;

/// Our node, the peer it knows, and the monitor over them.
struct Bench {
    client: Arc<Client>,
    monitor: Arc<Monitor>,
    repository: Arc<PeerRepository>,
    clock: Arc<ManualClock>,
    chain: Arc<TestChain>,
    conflicts: Arc<ConflictSanctions>,
    node: Arc<ServedNode>,
    peer: SharedPeer,
}

/// A node on `ours` and a peer at `at(1)` that serves `theirs`, known to the node, with the
/// sanctions the verifier and the monitor share.
async fn bench(
    ours: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    theirs: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
) -> Bench {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let node = Arc::new(ServedNode::new(theirs));
    let mut servers = HashMap::new();
    servers.insert(at(1), serve(&node, server_options(), vec![]).await);
    let chain = Arc::new(TestChain::new(ours));
    let clock = Arc::new(ManualClock::new(START_MS));
    let repository = Arc::new(PeerRepository::new());
    let options = Arc::new(P2pOptions {
        version: VERSION.to_owned(),
        ..P2pOptions::default()
    });
    let conflicts = Arc::new(ConflictSanctions::new(
        Duration::from_secs(600),
        clock.clone(),
    ));
    let verifier = PeerVerifier::new(chain.clone(), chain.clone(), clock.clone())
        .with_conflicts(Arc::clone(&conflicts));
    let client = Arc::new(
        Communicator::new(CommunicatorParts {
            transport: Arc::new(connector(servers, source())),
            verifier: Arc::new(verifier),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: chain.clone(),
            online: Arc::new(Online),
            attestations: heartwood_p2p::attestation::AttestationStore::new(),
            events: Arc::new(NoEvents),
            options: Arc::clone(&options),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
        })
        .expect("the options name a version"),
    );
    let view: Arc<dyn ChainView> = chain.clone();
    let wall: Arc<dyn Clock> = clock.clone();
    let monitor = Arc::new(
        NetworkMonitor::new(MonitorParts {
            client: Arc::clone(&client),
            acceptor: Arc::new(NoAcceptor),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: view,
            events: Arc::new(NoEvents),
            options: Arc::clone(&options),
            clock: wall,
            sampler: Sampler::from_os().expect("a random source"),
            runtime: tokio::runtime::Handle::current(),
        })
        .with_conflicts(Arc::clone(&conflicts)),
    );
    let peer = SharedPeer::new(Peer::new(at(1), 4002));
    repository.set(peer.clone());
    Bench {
        client,
        monitor,
        repository,
        clock,
        chain,
        conflicts,
        node,
        peer,
    }
}

impl Bench {
    /// A full verification of the peer, as a cleanse makes it.
    async fn full_ping(&self) {
        let pinged = self.client.ping(&self.peer, PING, false, true, false).await;
        assert!(pinged.expect("the ping is answered").is_some());
    }

    /// A fast ping of the peer, as the forger's `getNetworkState` and `pingAll` make it: it
    /// refreshes the status and never the common height.
    async fn fast_ping(&self) {
        let pinged = self.client.ping(&self.peer, PING, false, true, true).await;
        assert!(pinged.expect("the ping is answered").is_some());
    }

    /// What the follower does when the node is idle: the claims the monitor names, the ones whose
    /// common block is a fork of the node's tip (not its tip, not the claim's own height) and
    /// lies below the finalized height conflict with local finality, and the monitor is told of
    /// their peers and tips; the verification it makes in the background is waited for.
    async fn follower_looks(&self) {
        let tip = self.chain.last_block().header.height;
        let floor = self.chain.finalized_height();
        for claim in self.monitor.tip_claims() {
            let conflicts =
                claim.common < tip && claim.common < claim.header.height && claim.common < floor;
            if conflicts && let Some(check) = self.monitor.claim_conflicts(claim.ip, claim.id) {
                check.await.expect("the verification runs");
            }
        }
    }
}

/// The trace's sequence: a peer verified fully while it held a minority branch, then it reorganised
/// onto the node's chain, then only fast pings, then the finalized height passed the fork point.
/// It holds the node's own chain exactly, so it is not sanctioned and it stays a peer.
#[tokio::test(start_paused = true)]
async fn a_peer_that_reorganised_onto_the_nodes_chain_is_not_sanctioned_when_finality_passes_its_old_fork_point()
 {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours.clone(), theirs).await;
    bench.full_ping().await;
    let verification = bench.peer.snapshot().verification.expect("verified");
    assert_eq!(verification.highest_common_height, 5, "a fork at block 5");
    assert_eq!(bench.monitor.tip_claims().len(), 1, "the fork is a claim");
    // The peer reorganises onto the node's branch; from now on only fast pings refresh it.
    bench.node.reorg(ours[..9].to_vec());
    bench.clock.advance(10_000);
    bench.fast_ping().await;
    let state = bench.peer.snapshot().state.expect("a state");
    assert_eq!(state.id, ours[8].id, "the peer's tip is the node's block 9");
    // Finality moves on past the old fork point.
    bench.chain.set_finalized(7);
    bench.follower_looks().await;
    // Whatever the claim was, the peer's chain holds the node's block at every height.
    bench.clock.advance(5_000);
    assert!(
        bench.conflicts.takes_from(at(1)),
        "an honest peer is not sanctioned"
    );
    assert!(bench.repository.has(at(1)), "and it stays a peer");
}

/// A fast ping that names a block of the node's chain leaves the full verification of the old fork
/// as it was, and the old common height is not paired with the new tip: the peer names no claim.
#[tokio::test(start_paused = true)]
async fn a_fast_ping_that_names_another_tip_leaves_no_claim_of_the_old_verification() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours.clone(), theirs).await;
    bench.full_ping().await;
    assert_eq!(bench.monitor.tip_claims().len(), 1, "the fork is a claim");
    bench.node.reorg(ours[..9].to_vec());
    bench.clock.advance(10_000);
    bench.fast_ping().await;
    assert!(bench.peer.snapshot().verification.expect("kept").forked());
    assert!(
        bench.monitor.tip_claims().is_empty(),
        "no claim of a stale verification"
    );
}

/// A peer that holds another real block at a height below the finalized height is sanctioned: the
/// verification the node makes of it again, as the claim asks, finds the conflict itself.
#[tokio::test(start_paused = true)]
async fn a_peer_that_holds_another_block_below_the_finalized_height_is_sanctioned() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours, theirs).await;
    bench.full_ping().await;
    assert_eq!(bench.monitor.tip_claims().len(), 1, "the fork is a claim");
    bench.chain.set_finalized(7);
    bench.follower_looks().await;
    bench.clock.advance(5_000);
    assert!(!bench.conflicts.takes_from(at(1)), "the conflict is found");
    assert!(!bench.repository.has(at(1)), "and the peer is forgotten");
    assert!(
        bench.peer.snapshot().violations.is_empty(),
        "with no violation"
    );
}

/// A claim that conflicts with local finality makes one verification of its peer per claimed tip:
/// the same tip named again does not make another, and another tip does.
#[tokio::test(start_paused = true)]
async fn a_claim_is_checked_by_one_verification_per_peer_and_claimed_tip() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    // Finality has not passed the fork point: the peer stays, whatever the claim says.
    let bench = bench(ours, theirs.clone()).await;
    bench.full_ping().await;
    let first = bench.peer.snapshot().last_pinged.expect("pinged");
    let claimed = theirs[8].id;
    bench.clock.advance(10_000);
    let verification = bench.monitor.claim_conflicts(at(1), claimed);
    verification.expect("a first check").await.unwrap();
    let second = bench.peer.snapshot().last_pinged.expect("pinged");
    assert_eq!(second, first + 10_000, "the peer was verified again");
    assert!(
        bench.conflicts.takes_from(at(1)),
        "the fork is above the finalized block"
    );
    // The same claim again, while the peer's chain is as it was: no verification.
    bench.clock.advance(10_000);
    assert!(bench.monitor.claim_conflicts(at(1), claimed).is_none());
    assert_eq!(
        bench.peer.snapshot().last_pinged,
        Some(second),
        "not verified again"
    );
    // Another tip within the minute is not verified either: one forced verification per peer a
    // minute, whatever the tip. A claim that comes and goes, then comes back, is no loop.
    let other = ours_id(&bench);
    assert!(
        bench.monitor.claim_conflicts(at(1), other).is_none(),
        "one a minute"
    );
    bench.clock.advance(61_000);
    bench
        .monitor
        .claim_conflicts(at(1), other)
        .expect("another tip")
        .await
        .unwrap();
    bench.clock.advance(10_000);
    assert!(bench.monitor.claim_conflicts(at(1), claimed).is_none());
    assert!(bench.monitor.claim_conflicts(at(1), other).is_none());
    // An address that is no peer is not checked.
    assert!(bench.monitor.claim_conflicts(at(9), claimed).is_none());
}

/// The id of the node's tip.
fn ours_id(bench: &Bench) -> heartwood_crypto::blocks::BlockId {
    bench.chain.last_block().id
}

/// A peer on a fork that goes on extending it: a fast ping that names its new tip leaves no claim
/// (the old common height is no longer paired with the new header) and marks the peer for a full
/// verification, which the next cleanse makes against the new tip: the peer is a claim again.
#[tokio::test(start_paused = true)]
async fn a_peer_that_extends_its_fork_under_fast_pings_is_verified_fully_again() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let longer = fork(&ours, 5, 11, 3, |_| None);
    let bench = bench(ours, theirs).await;
    bench.full_ping().await;
    assert_eq!(bench.monitor.tip_claims().len(), 1, "the fork is a claim");
    // The peer extends the same fork; the forger's pings are fast and come within two minutes.
    bench.node.reorg(longer.clone());
    bench.clock.advance(10_000);
    bench.fast_ping().await;
    assert!(
        bench.monitor.tip_claims().is_empty(),
        "no claim of the old verification"
    );
    // The next cleanse verifies it fully, though it was pinged lately.
    bench.clock.advance(10_000);
    bench.monitor.cleanse_peers(CleanseOptions::default()).await;
    let claims = bench.monitor.tip_claims();
    assert_eq!(claims.len(), 1, "the extended fork is a claim again");
    assert_eq!(claims[0].id, longer[10].id);
    assert_eq!(claims[0].common, 5);
}

/// The same peer, when finality passes its fork point while it extends the fork under fast
/// pings: the full verification the fast ping called for finds the conflict and sanctions it.
#[tokio::test(start_paused = true)]
async fn a_conflict_that_moves_with_the_peers_tip_is_found_by_the_next_cleanse() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let longer = fork(&ours, 5, 11, 3, |_| None);
    let bench = bench(ours, theirs).await;
    bench.full_ping().await;
    bench.node.reorg(longer);
    bench.clock.advance(10_000);
    bench.fast_ping().await;
    bench.chain.set_finalized(7);
    bench.follower_looks().await;
    assert!(
        bench.conflicts.takes_from(at(1)),
        "no claim, so nothing is sanctioned yet"
    );
    bench.clock.advance(10_000);
    bench.monitor.cleanse_peers(CleanseOptions::default()).await;
    assert!(
        !bench.conflicts.takes_from(at(1)),
        "the full verification finds the conflict"
    );
}

/// A block the peer itself posted, whose parent is the node's block below the finalized height, is
/// fresh evidence and not a cached height: the peer is sanctioned at once, though its status names
/// the node's own chain, and the node makes no verification of it. The posted block is a real one
/// of a fork, signed normally.
#[tokio::test(start_paused = true)]
async fn a_peer_that_posts_a_block_on_a_fork_below_the_finalized_height_is_sanctioned_at_once() {
    let ours = chain(12, 0);
    let fork = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours.clone(), ours).await;
    bench.full_ping().await;
    assert!(
        bench.monitor.tip_claims().is_empty(),
        "the peer is on the node's chain"
    );
    let pinged = bench.peer.snapshot().last_pinged;
    // Block 6 of the fork has the node's block 5 as its parent.
    let posted = &fork[5];
    let now = Clock::now_ms(&*bench.clock);
    bench
        .monitor
        .note_posted_claim(at(1), (&posted.header, posted.id), 5, now);
    bench.chain.set_finalized(7);
    bench.follower_looks().await;
    assert!(
        !bench.conflicts.takes_from(at(1)),
        "the posted block is the evidence"
    );
    assert!(!bench.repository.has(at(1)), "and the peer is forgotten");
    assert_eq!(
        bench.peer.snapshot().last_pinged,
        pinged,
        "with no verification"
    );
    // Blocks posted again under new ids make nothing more of a peer that is gone.
    assert!(bench.monitor.claim_conflicts(at(1), fork[6].id).is_none());
}

/// A forced verification that did not run (the peer is ignored) says nothing of the claim: when the
/// peer is no longer ignored, the same claim of the same tip is checked, and the conflicting peer
/// is sanctioned.
#[tokio::test(start_paused = true)]
async fn a_check_that_did_not_run_is_made_again_for_the_same_claim() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours, theirs).await;
    bench.full_ping().await;
    let claim = bench.monitor.tip_claims()[0];
    bench.chain.set_finalized(7);
    // Three infractions: the ping that would verify the peer is skipped.
    let now = Clock::now_ms(&*bench.clock);
    bench.peer.with(|p| {
        (0..3).for_each(|n| p.add_infraction(now + n));
    });
    let skipped = bench.monitor.claim_conflicts(at(1), claim.id);
    skipped.expect("a check").await.unwrap();
    assert!(bench.conflicts.takes_from(at(1)), "nothing was found");
    // The infractions pass and the minute is over: the claim is checked again.
    bench.clock.advance(601_000);
    let again = bench.monitor.claim_conflicts(at(1), claim.id);
    again.expect("the claim is checked again").await.unwrap();
    assert!(!bench.conflicts.takes_from(at(1)), "the conflict is found");
}

/// A conclusive check of a claim stands for a minute and no longer: a peer verified and kept while
/// its fork was above finality, whose tip does not change, is checked again when finality has
/// passed the fork point, and sanctioned.
#[tokio::test(start_paused = true)]
async fn a_claim_checked_conclusively_is_checked_again_after_a_minute() {
    let ours = chain(12, 0);
    let theirs = fork(&ours, 5, 9, 3, |_| None);
    let bench = bench(ours, theirs).await;
    bench.full_ping().await;
    let claim = bench.monitor.tip_claims()[0];
    let first = bench.monitor.claim_conflicts(at(1), claim.id);
    first.expect("a check").await.unwrap();
    assert!(
        bench.conflicts.takes_from(at(1)),
        "the fork is above finality"
    );
    bench.clock.advance(10_000);
    bench.chain.set_finalized(7);
    assert!(
        bench.monitor.claim_conflicts(at(1), claim.id).is_none(),
        "not within the minute"
    );
    bench.clock.advance(61_000);
    let again = bench.monitor.claim_conflicts(at(1), claim.id);
    again.expect("checked again").await.unwrap();
    assert!(!bench.conflicts.takes_from(at(1)), "the conflict is found");
}
