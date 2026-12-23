//! Blocks that an honest peer posts and the node refuses for its own view of the chain: a block
//! of another fork, a block ahead of or behind the node, a block of another producer's slot. The
//! node refuses them and gives their sender no offence; the session they came on stays open.
//!
//! Every block here is made by the forger's production builders (`assemble`, `seal`) over a
//! header the rules would accept on the fork it belongs to, and signed by the validator's key:
//! nothing is altered after it is signed. The node's refusals are the real processor's, on the
//! real state of the development genesis.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, BlockSink, ChainRules, IncomingBlock, ProcessContext, Refused,
    Verdict,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::genesis::devnet::address_of_seed;
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal};
use heartwood_kernel::SystemClock;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::scoring::Source;
use heartwood_p2p::server::seams::SessionId;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{
    AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope, SigningTag,
};
use heartwood_state::round_state::{RewardRules, RoundState, reward_for};
use heartwood_state::{ApplyContext, State};
use zeroize::Zeroizing;

use super::{
    Shape, Tree, attach, core_profile, forger, free_port, genesis_shaped, id_at, iso, now_seconds,
    prepare, reach, tree_seated, until,
};
use crate::app::faults::{BlockBlame, BlockFaults, HeldBlocks, PostedBlame};
use crate::app::network::POLICY;
use crate::app::relay::{Extras, Serving};
use crate::app::services::{BlockSources, copy_of};
use crate::app::testing::Genesis;
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;
use heartwood_cli::Role;

/// The block time of these tests, in seconds.
const BLOCK_TIME: u8 = 4;

/// Makes the blocks of one validator of a network, as its forger does.
struct Maker {
    rules: BlockRules,
    secret: AnySecretKey,
    scope: SigningScope,
    producer: [u8; 32],
    reward: u128,
}

impl Maker {
    /// The maker of the validator the first seat names, over the genesis round.
    fn new(genesis: &Genesis) -> Maker {
        let seated = *genesis.state.round().order().first().unwrap();
        Maker::of(genesis, seated, genesis.state.round())
    }

    /// The maker of the validator `who`, with the reward it earns in `round` (the round the
    /// block is in): its own key signs and its own address is the producer.
    fn of(genesis: &Genesis, who: heartwood_primitives::Address, round: &RoundState) -> Maker {
        let validator = (genesis.seeds.validators.iter())
            .find(|validator| address_of_seed(&validator.account) == who)
            .expect("the validator is one of the fixture's");
        let params = genesis.milestones.at(2);
        let rewards = RewardRules::from_params(params).unwrap();
        Maker {
            rules: BlockRules::from_params(params).unwrap(),
            secret: AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(
                validator.consensus,
            ))),
            scope: chain_scope(genesis),
            producer: *who.as_bytes(),
            reward: reward_for(round, &who, &rewards).unwrap().units(),
        }
    }

    /// The block at `height` over `previous`, in the slot `slot`, empty, made by this validator
    /// and signed with its own key.
    fn block(&self, height: u32, previous: [u8; 32], slot: u32) -> Vec<u8> {
        let facts = SlotFacts {
            height,
            timestamp: slot * u32::from(BLOCK_TIME),
            previous_block: previous,
            producer: self.producer,
            reward: self.reward,
            withheld: false,
        };
        let unsigned = assemble(&facts, &self.rules, &[]).unwrap();
        let id = unsigned.id().unwrap();
        let message = self.scope.message(SigningTag::Block, id.as_bytes());
        let signature = sign(&self.secret, &message).unwrap();
        seal(&unsigned, signature.as_bytes()).unwrap().bytes
    }
}

fn chain_scope(genesis: &Genesis) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: genesis.network.chain_id,
            genesis_hash: genesis.network.genesis_hash.expect("a genesis hash"),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn id_of(bytes: &[u8]) -> [u8; 32] {
    *ChainBlock::decode(bytes).unwrap().id.as_bytes()
}

/// The rules of the development network, as the processor reads them.
struct Rules {
    milestones: Milestones,
    scope: SigningScope,
}

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.block_context(1)
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

#[derive(Default)]
struct Scored(Mutex<Vec<IpAddr>>);

impl BlockBlame for Scored {
    fn refused_block(&self, ip: IpAddr) {
        self.0.lock().unwrap().push(ip);
    }

    fn set_aside(&self, _ip: IpAddr) {}
}

#[derive(Default)]
struct Offences(Mutex<Vec<(Source, SessionId)>>);

impl PostedBlame for Offences {
    fn refused_posted(&self, source: Source, session: SessionId) {
        self.0.lock().unwrap().push((source, session));
    }
}

/// A chain of the height `0` with nothing held: every block is judged by its code alone.
struct Tipped(u32);

impl HeldBlocks for Tipped {
    fn tip_height(&self) -> u32 {
        self.0
    }

    fn held_copy(&self, _id: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }

    fn oldest_held(&self) -> u32 {
        1
    }
}

/// What the node did with a refused posted block: the offences the server was told to give and
/// the peers the monitor was told to give its violation.
struct Held {
    offences: Vec<(Source, SessionId)>,
    violations: Vec<IpAddr>,
}

/// The wiring of the policy over fakes: what the node does with a block `bytes` that the peer at
/// 203.0.113.9 posted on the socket 9 and the node refused with `verdict` and `code`.
fn posted_and_refused(
    tip: u32,
    bytes: &[u8],
    verdict: Verdict,
    code: Option<&'static str>,
) -> Held {
    let sources = Arc::new(BlockSources::default());
    let offences = Arc::new(Offences::default());
    let scored = Arc::new(Scored::default());
    let faults = BlockFaults::new(
        Arc::clone(&sources),
        scored.clone(),
        Arc::new(Tipped(tip)),
        Arc::new(SystemClock),
    )
    .with_posted(offences.clone());
    let sender: IpAddr = "203.0.113.9".parse().unwrap();
    sources.note_posted(id_of(bytes), copy_of(bytes), sender, None, SessionId(9));
    let block = IncomingBlock {
        bytes: bytes.to_vec(),
    };
    faults.refused(&Refused {
        block: &block,
        from_forger: false,
        verdict,
        code,
    });
    Held {
        offences: offences.0.lock().unwrap().clone(),
        violations: scored.0.lock().unwrap().clone(),
    }
}

/// The validator the round schedules for `slot`.
fn scheduled(round: &RoundState, slot: u32) -> heartwood_primitives::Address {
    *round.scheduled(u64::from(slot)).expect("a scheduled seat")
}

#[test]
fn well_formed_blocks_an_honest_peer_posts_are_refused_for_the_nodes_view_and_given_no_offence() {
    let shape = Shape {
        block_time: Some(BLOCK_TIME),
        ..Shape::default()
    };
    let genesis = genesis_shaped(2, &iso(now_seconds() - 1), &shape);
    let rules = Rules {
        milestones: genesis.milestones.clone(),
        scope: chain_scope(&genesis),
    };
    let mut state = (*genesis.state).clone();
    let tip_id = *state.tip().id.as_bytes();
    let now = 1_000;
    let judge = |state: &mut State, bytes: &[u8]| {
        let ctx = ProcessContext::new(&rules, state.height() + 1, now);
        let block = IncomingBlock {
            bytes: bytes.to_vec(),
        };
        BlockProcessor.process(state, &ctx, &block)
    };
    // The block `who` makes in its own scheduled slot, in the round the state is in: valid on the
    // fork it belongs to, and signed by its own key.
    let made = |state: &State, who, height, previous, slot| {
        Maker::of(&genesis, who, state.round()).block(height, previous, slot)
    };

    // The node's chain: the block of the seat scheduled for the first slot is valid, and applied.
    let round = state.round().clone();
    let first_slot = 1;
    let first_seat = scheduled(&round, first_slot);
    let first = made(&state, first_seat, 2, tip_id, first_slot);
    assert!(
        judge(&mut state, &first).is_ok(),
        "a block the builders make for the scheduled seat is valid"
    );
    let first_id = id_of(&first);
    // A rival of it: the seat scheduled for the slot after, on the same parent. A valid block of
    // another fork, made by the seat whose slot it is.
    let rival_slot = first_slot + 1;
    let rival_seat = scheduled(&round, rival_slot);
    let rival = made(&state, rival_seat, 2, tip_id, rival_slot);
    // The next block of the node's own chain is in the round the state is in now: a seat that is
    // not scheduled for the slot, with its own key, is the honest block of another schedule.
    let next = 3;
    let next_round = state.round().clone();
    let seat_of_next = scheduled(&next_round, next);
    let other_seat = *next_round
        .order()
        .iter()
        .find(|seat| **seat != seat_of_next)
        .expect("a second seat");

    let cases: Vec<(&str, Vec<u8>, Verdict, Option<&str>)> = vec![
        (
            "a rival of the tip, at the tip's height",
            rival.clone(),
            Verdict::InvalidBlock,
            Some("bad_height"),
        ),
        (
            "the next block of the rival fork, a parent the node does not hold",
            made(&state, seat_of_next, 3, id_of(&rival), next),
            Verdict::InvalidBlock,
            Some("bad_previous"),
        ),
        (
            "a slot that is not after the parent's",
            made(&state, seat_of_next, 3, first_id, first_slot),
            Verdict::InvalidBlock,
            Some("bad_slot"),
        ),
        (
            "another seat's own block in the slot the node's schedule gives to a different seat",
            made(&state, other_seat, 3, first_id, next),
            Verdict::InvalidBlock,
            Some("wrong_producer"),
        ),
        (
            "a slot that has not started by the node's clock",
            made(
                &state,
                seat_of_next,
                3,
                first_id,
                now / u32::from(BLOCK_TIME) + 50,
            ),
            Verdict::Later,
            None,
        ),
    ];
    for (name, bytes, verdict, code) in cases {
        let refused = judge(&mut state, &bytes).expect_err(name);
        assert_eq!(refused.verdict(), verdict, "{name}");
        assert_eq!(refused.code(), code, "{name}");
        assert_eq!(
            state.height(),
            2,
            "a refused block leaves the state: {name}"
        );
        // No offence, and not the monitor's violation either: the peer stays a usable source.
        let held = posted_and_refused(2, &bytes, refused.verdict(), refused.code());
        assert!(held.offences.is_empty(), "{name}: {:?}", held.offences);
        assert!(held.violations.is_empty(), "{name}: {:?}", held.violations);
    }

    // The same wiring does give the offence for a code that needs no local state, so the
    // silence above is the table's and not a seam that is never wired.
    let held = posted_and_refused(2, &first, Verdict::InvalidBlock, Some("trailing_bytes"));
    assert_eq!(held.offences.len(), 1);
    assert_eq!(held.offences[0].1, SessionId(9));
    assert_eq!(held.violations.len(), 1);
}

/// A refusal the node thread reported: the block's id, the verdict and the code.
type Heard = ([u8; 32], Verdict, Option<&'static str>);

/// The sink that sees every refusal first, then passes it on.
struct Spy {
    inner: Arc<dyn BlockSink>,
    seen: Arc<Mutex<Vec<Heard>>>,
}

impl BlockSink for Spy {
    fn refused(&self, refused: Refused<'_>) {
        let id = id_of(&refused.block.bytes);
        self.seen
            .lock()
            .unwrap()
            .push((id, refused.verdict, refused.code));
        self.inner.refused(refused);
    }

    fn matched(&self, id: &heartwood_crypto::blocks::BlockId) {
        self.inner.matched(id);
    }
}

/// A relay of the core role at `ip:port` on loopback, with `extras`.
async fn serving_with(
    config: &RelayConfig,
    ip: Ipv4Addr,
    port: u16,
    extras: Extras,
) -> (Serving, Option<forger::Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = Serving::start_with(config, prepared, 0, extras)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// Two relays over loopback: A made the chain with its forger, which now rests, and B, the node
/// under test, follows it to the same tip. A is the honest peer.
struct Pair {
    /// The second the network's epoch is at.
    started: i64,
    tree_a: Tree,
    a: Serving,
    a_ip: Ipv4Addr,
    b: Serving,
    /// Every refusal B's node thread reported.
    seen: Arc<Mutex<Vec<Heard>>>,
    tip: heartwood_state::machine::Tip,
}

async fn followed_pair(name: &str, seats: u8, octet: u8) -> Pair {
    let started = now_seconds() - 1;
    let epoch = iso(started);
    let shape = Shape {
        block_time: Some(BLOCK_TIME),
        ..Shape::default()
    };
    let (tree_a, _) = tree_seated(&format!("{name}-a"), &epoch, &shape, seats);
    let a_ip = Ipv4Addr::new(127, 0, 0, octet);
    let b_ip = Ipv4Addr::new(127, 0, 0, octet + 1);
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_with(&config_a, a_ip, a_port, Extras::default()).await;
    let forging = attach(plan, &a).await;
    reach(&a, 4).await;

    let tree_b = Tree::of(&format!("{name}-b"), genesis_shaped(seats, &epoch, &shape));
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    tree_b.peers(&[serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    })]);
    let config_b = tree_b.load();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let extras = Extras {
        wrap_sink: Some(Box::new({
            let seen = Arc::clone(&seen);
            move |inner| Arc::new(Spy { inner, seen })
        })),
        ..Extras::default()
    };
    let (b, _) = serving_with(&config_b, b_ip, b_port, extras).await;
    let at = a.handle.committed().tip.height;
    reach(&b, at).await;
    until("B to report synced", 30, || b.view.published().synced).await;
    // The monitor of B accepts A, its seed, as a peer: without one, a violation has no peer to
    // fall on and the checks after the refused block would show nothing.
    b.relay.monitor.populate_seed_peers().await.unwrap();
    assert_eq!(b.relay.monitor.peer_count(), 1, "B holds A as a peer");

    // A's forger rests; both relays hold the same chain.
    forging.stop().await;
    let mut queue = a.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("A's queue to be idle")
    .unwrap();
    let tip = a.handle.committed().tip;
    reach(&b, tip.height).await;
    assert_eq!(id_at(&b, tip.height), Some(*tip.id.as_bytes()));
    Pair {
        started,
        tree_a,
        a,
        a_ip,
        b,
        seen,
        tip,
    }
}

impl Pair {
    /// Wait until the clock of this test has started the slot `slot`.
    async fn until_started(&self, slot: u32) {
        until("the slot to have started", 60, || {
            u32::try_from(now_seconds() - self.started).unwrap()
                >= (slot + 1) * u32::from(BLOCK_TIME)
        })
        .await;
    }

    /// The sessions A has open on B.
    fn sessions(&self) -> Vec<SessionId> {
        self.b.relay.server.sessions_of(IpAddr::V4(self.a_ip))
    }

    /// A posts `bytes` with its real monitor, and the postBlock limit's window is let to pass.
    async fn post(&self, bytes: &[u8]) {
        let block = ChainBlock::decode(bytes).unwrap();
        self.a.relay.monitor.broadcast_block(&block).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// A's address and node id are not banned on B and every session in `before` is still open.
    fn assert_untouched(&self, name: &str, before: &[SessionId]) {
        let server = &self.b.relay.server;
        let peer = IpAddr::V4(self.a_ip);
        assert_eq!(server.ban_reason(peer), None, "{name}");
        assert_eq!(
            server.node_ban_reason(self.a.relay.transport.node_id.0),
            None,
            "{name}"
        );
        let after = self.sessions();
        assert!(
            before.iter().all(|session| after.contains(session)),
            "{name}: the sessions {before:?} of the honest peer are still open, now {after:?}"
        );
    }

    /// A is still a source for B's monitor, which gives a block at `height` only to a peer with no
    /// violation in its window (the monitor's public seam: `download_block_at_height`). An empty
    /// answer or an error is asked again for up to twenty seconds, because on a busy machine the
    /// request (which has a two-second limit of its own) can miss its time once. A peer with a
    /// violation (`FAULT_WINDOW_MS`) or set aside (`ASIDE_MS`) stays out for far longer than the
    /// wait, so the retry cannot turn such a peer into a source. Each request is also bounded by
    /// what is left of the twenty seconds: a request waits, before its own limit starts, for the
    /// client's getBlocks rate limit to the peer, which B's own follower and checks share, and on a
    /// machine with little CPU to spare that wait alone could outlast the test.
    ///
    /// B's follower is stopped first, so it ends B's part in the test. That limit is one getBlocks
    /// in two seconds, and the idle follower asks A every 500 ms, skipping a tick the limit would
    /// hold: its ticks fall on the same grid as the windows it opens, so it often takes the next
    /// window in the millisecond it opens, while a waiting request looks again only every second.
    /// With the follower running, the request could wait out all twenty seconds.
    async fn assert_usable_source(&self, name: &str, height: u32) {
        let mut follower = self.b.follower.subscribe();
        self.b.follower.stop();
        tokio::time::timeout(Duration::from_secs(10), async {
            while follower.changed().await.is_ok() {}
        })
        .await
        .expect("B's follower to stop");
        let limit = tokio::time::Instant::now() + Duration::from_secs(20);
        let monitor = &self.b.relay.monitor;
        let block = loop {
            let left = limit.saturating_duration_since(tokio::time::Instant::now());
            let asked = monitor.download_block_at_height(IpAddr::V4(self.a_ip), height);
            let answer = tokio::time::timeout(left, asked).await.unwrap_or(Ok(None));
            if matches!(answer, Ok(Some(_))) || tokio::time::Instant::now() >= limit {
                break answer.unwrap_or_else(|error| panic!("{name}: {error:?}"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        assert!(
            block.is_some(),
            "{name}: the honest peer is no source of blocks for the monitor"
        );
    }

    /// Every refusal B's node thread reported is one that gives no offence.
    fn assert_no_refusal_is_a_ban(&self) {
        for (id, verdict, code) in self.seen.lock().unwrap().iter() {
            assert!(
                !crate::app::posted_codes::needs_no_local_state(*code),
                "{id:?} {verdict:?} {code:?}"
            );
        }
    }

    async fn stop(self) {
        self.b.stop(Ok(())).await.expect("a clean stop");
        self.a.stop(Ok(())).await.expect("a clean stop");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_peer_on_another_fork_posts_valid_blocks_and_its_session_stays_open() {
    let pair = followed_pair("posted-one", 1, 41).await;
    let (a, b, tip) = (&pair.a, &pair.b, pair.tip);
    let parent = id_at(b, tip.height - 1).expect("the tip's parent");

    // The rival fork: a block on the tip's parent in the slot after the tip's, and its successor.
    // Both are valid on the fork they belong to; the node holds the other fork. The postBlock
    // route answers a block that does not chain to the node's last block with `false`, and the
    // node never judges it (the two-seat test below is the one the node refuses); the peer is
    // not punished and its socket is not touched.
    let slot_of_tip = tip.timestamp / u32::from(BLOCK_TIME);
    let (rival_slot, next_slot) = (slot_of_tip + 1, slot_of_tip + 2);
    pair.until_started(next_slot).await;
    let maker = Maker::new(&pair.tree_a.genesis);
    let rival = maker.block(tip.height, parent, rival_slot);
    let successor = maker.block(tip.height + 1, id_of(&rival), next_slot);
    // The block that does extend the node's chain, from the same honest peer afterwards: the
    // node applies it, on the session that stayed open.
    let extension = maker.block(tip.height + 1, *tip.id.as_bytes(), rival_slot);

    // The sessions the honest peer has on B before anything is posted.
    let sessions = pair.sessions();
    assert!(!sessions.is_empty(), "A has a session open on B");
    for (name, bytes) in [
        ("a block of the rival fork", rival),
        ("the successor of that block", successor),
        ("a block that extends the node's tip", extension.clone()),
    ] {
        pair.post(&bytes).await;
        pair.assert_untouched(name, &sessions);
        // The postBlock limit is a few blocks in a few seconds: let the window pass.
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    // The node held its own fork until the block that extends it: it applied that block.
    reach(b, tip.height + 1).await;
    assert_eq!(
        id_at(b, tip.height + 1),
        Some(id_of(&extension)),
        "the honest peer's block that extends the node's tip is applied"
    );
    assert_eq!(id_at(b, tip.height), Some(*tip.id.as_bytes()));
    pair.assert_no_refusal_is_a_ban();
    let _ = a;
    pair.stop().await;
}

/// The live test of the refusal rule, on a chain of two seats. A's forger holds one seat's key. The
/// honest peer on another fork is the other seat: it posts its own valid block, signed by its own
/// key, in a slot the node's schedule gives to A's seat, chained to the node's tip. The route lets
/// it through (chained, a seated and ranked producer) and the node thread refuses it
/// `wrong_producer`, by the real processor. No ban, no offence, the session stays; and the block
/// of A's seat in the same slot, posted afterwards on that session, is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_refuses_the_valid_block_of_another_schedule_and_the_session_stays_open() {
    let pair = followed_pair("posted-two", 2, 43).await;
    let (b, tip) = (&pair.b, pair.tip);
    let genesis = &pair.tree_a.genesis;
    let ours = *genesis.state.round().order().first().unwrap();
    let theirs = *genesis
        .state
        .round()
        .order()
        .iter()
        .find(|seat| **seat != ours)
        .expect("a second seat");
    // The round the node's next block is in, and the first slot of it that is A's seat's.
    let committed = b.handle.committed();
    let round = committed.round_of_next_block().clone();
    let slot_of_tip = tip.timestamp / u32::from(BLOCK_TIME);
    let slot = (slot_of_tip + 1..slot_of_tip + 10)
        .find(|slot| *round.scheduled(u64::from(*slot)).unwrap() == ours)
        .expect("a slot of A's seat within a few");
    pair.until_started(slot).await;

    let rival = Maker::of(genesis, theirs, &round).block(tip.height + 1, *tip.id.as_bytes(), slot);
    let extension =
        Maker::of(genesis, ours, &round).block(tip.height + 1, *tip.id.as_bytes(), slot);
    let sessions = pair.sessions();
    assert!(!sessions.is_empty(), "A has a session open on B");

    pair.post(&rival).await;
    let rival_id = id_of(&rival);
    until("the node thread to refuse the block", 30, || {
        (pair.seen.lock().unwrap().iter()).any(|(id, ..)| *id == rival_id)
    })
    .await;
    assert_eq!(
        pair.seen.lock().unwrap().as_slice(),
        [(rival_id, Verdict::InvalidBlock, Some("wrong_producer"))],
        "the node refused the valid block of another schedule"
    );
    pair.assert_untouched("the refused block of another seat", &sessions);
    assert_eq!(b.handle.committed().tip.height, tip.height);

    // The postBlock limit is a few blocks in a few seconds: let the window pass.
    tokio::time::sleep(Duration::from_secs(3)).await;
    pair.post(&extension).await;
    reach(b, tip.height + 1).await;
    assert_eq!(id_at(b, tip.height + 1), Some(id_of(&extension)));
    pair.assert_untouched("the block of the node's own seat", &sessions);
    pair.assert_no_refusal_is_a_ban();
    // The honest peer has no violation of the monitor: it is still a usable source of blocks. A
    // violation or a setting aside would last far longer than this test, so the check holds for
    // the refused block as well as for the applied one.
    pair.assert_usable_source("after the refused block of another seat", tip.height)
        .await;
    pair.stop().await;
}

/// Two relays on two branches end on the better one. A and B hold one chain; A is then given a
/// longer branch that parts from it at the tip's parent (two valid blocks of A's seat in the two
/// slots after the tip's), through its node's fork choice: a page offered to its node, which
/// replays the page and switches. B's download no longer follows its tip; it has its peers verified
/// again, chooses the tip A claims, fetches A's branch page by page from A, replays it and switches:
/// both end on A's tip. The claims, the pages and the re-verification B's follower uses are the
/// relay's own, over its network monitor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_relays_on_two_branches_end_on_the_better_one() {
    use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
    use heartwood_crypto::blocks::BlockId;

    let pair = followed_pair("posted-switch", 1, 45).await;
    let (a, b, tip) = (&pair.a, &pair.b, pair.tip);
    let parent = id_at(b, tip.height - 1).expect("the tip's parent");
    let slot_of_tip = tip.timestamp / u32::from(BLOCK_TIME);
    pair.until_started(slot_of_tip + 2).await;
    let maker = Maker::new(&pair.tree_a.genesis);
    let first = maker.block(tip.height, parent, slot_of_tip + 1);
    let second = maker.block(tip.height + 1, id_of(&first), slot_of_tip + 2);
    let offer = BranchOffer {
        common: tip.height - 1,
        parent: BlockId::from_bytes(parent),
        ids: [&first, &second]
            .map(|bytes| BlockId::from_bytes(id_of(bytes)))
            .to_vec(),
        blocks: [&first, &second]
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .to_vec(),
        received: None,
    };
    let outcome = a.handle.offer_branch(offer).await.expect("an answer");
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    until("B to take A's branch", 120, || {
        id_at(b, tip.height + 1) == Some(id_of(&second))
    })
    .await;
    assert_eq!(id_at(b, tip.height), Some(id_of(&first)));
    pair.assert_no_refusal_is_a_ban();
    pair.stop().await;
}
