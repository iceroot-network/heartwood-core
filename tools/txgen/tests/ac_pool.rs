//! The stages of the pool cases of the swaps against the node's rules, on a chain whose first
//! milestone entry turns the swap release on. The pool's own refusals (`nonce_reserved`) are not
//! the rules' to make, so what is judged here is what the generator owes the live run: every
//! transaction is well formed and honestly signed, every swap is valid on its own (a pending one
//! is applied on a scratch ledger), a swap the pool is to evict or replace is refused by the rules
//! once the transaction that beats it is in a block (`offer_nonce_mismatch`), and the nonces each
//! stage assumes are the nonces the chain has once the stages before it are in blocks.

use std::cell::{Cell, RefCell};
use std::sync::OnceLock;
use std::time::Duration;

use heartwood_state::BlockScope;
use heartwood_state::Ledger;
use heartwood_state::TransactionHandlers;
use heartwood_state::finality::stall::Pause;
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::verify_signatures;
use heartwood_txgen::api::{Api, Reply};
use heartwood_txgen::assets::{Ctx, Staged};
use heartwood_txgen::edge::Phase;
use heartwood_txgen::plan::Cast;
use heartwood_txgen::pool::{self, PoolCast};
use heartwood_txgen::run::{AttestWait, Runner};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, context, make, nonce};

const SEED: &str = "ac-pool";
const FLOOD: u32 = 6;

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-pool",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.swaps=true".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

fn staged(fix: &Fixture, cast: &Cast, name: &str, tip: u32) -> Staged {
    let ctx = Ctx {
        dev: &fix.dev,
        cast,
        seed: SEED,
        tip,
        activation: None,
        source_nonce: 0,
    };
    pool::stage(name, &ctx, None, FLOOD).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Whether the rules of a block at `block` admit `item` on `ledger` (on a copy), with the code of
/// the refusal when they do not.
fn rules_say(
    fix: &Fixture,
    ledger: &Ledger,
    block: Block,
    item: &heartwood_txgen::plan::Planned,
) -> Result<(), String> {
    let ctx = context(&fix.dev, block);
    verify_signatures(&ctx, ledger, &item.tx).map_err(|e| format!("signature: {e:?}"))?;
    let mut scratch = ledger.clone();
    Handlers
        .apply(
            &ctx,
            &mut scratch,
            &item.tx,
            &mut BlockScope::plain(Pause::Free),
        )
        .map(|_| ())
        .map_err(|e| e.code().unwrap_or("no code").to_owned())
}

fn apply(fix: &Fixture, ledger: &mut Ledger, block: Block, item: &heartwood_txgen::plan::Planned) {
    let ctx = context(&fix.dev, block);
    let result = Handlers.apply(&ctx, ledger, &item.tx, &mut BlockScope::plain(Pause::Free));
    assert!(
        result.is_ok(),
        "{} by nonce {} was refused: {result:?}",
        item.operation(),
        item.nonce
    );
}

#[test]
fn every_pool_stage_is_valid_alone_and_the_nonces_each_assumes_are_the_chains() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let pool_cast = PoolCast::new(SEED, FLOOD);
    let mut ledger = fix.ledger.clone();
    let mut block = Block {
        height: fix.activation,
        slot: fix.activation,
        finalized: None,
    };
    let next = |block: &mut Block| -> Block {
        *block = Block {
            height: block.height + 1,
            slot: block.slot + 1,
            finalized: None,
        };
        *block
    };
    let mut refused_codes: Vec<(&str, String)> = Vec::new();
    for name in pool::STAGES {
        let made = staged(fix, &cast, name, block.height);
        // The nonces the stage assumes are the ledger's.
        for (address, want) in &made.edge.assumes {
            assert_eq!(
                nonce(&ledger, address),
                *want,
                "{name}: an account is at another nonce than the stage assumes"
            );
        }
        let mut posted: Vec<&heartwood_txgen::plan::Planned> = Vec::new();
        for phase in &made.edge.phases {
            match phase {
                Phase::Confirmed(stage) => {
                    for item in &stage.items {
                        apply(fix, &mut ledger, next(&mut block), item);
                    }
                }
                Phase::Pending(stage) => {
                    for item in &stage.items {
                        // Valid alone, the pool admits it; whether it ends in a block is the
                        // phases that follow: an awaited one does, a replaced or evicted one
                        // does not.
                        let at = Block {
                            height: block.height + 1,
                            slot: block.slot + 1,
                            finalized: None,
                        };
                        assert_eq!(
                            rules_say(fix, &ledger, at, item),
                            Ok(()),
                            "{name}: {}",
                            stage.name
                        );
                        posted.push(item);
                    }
                }
                Phase::Refused(stage) => {
                    for item in &stage.items {
                        let at = Block {
                            height: block.height + 1,
                            slot: block.slot + 1,
                            finalized: None,
                        };
                        // The rules would admit it: only the pool turns it away.
                        assert_eq!(
                            rules_say(fix, &ledger, at, item),
                            Ok(()),
                            "{name}: {}",
                            stage.name
                        );
                        refused_codes.push((name, item.expect.expect("a refusal").to_owned()));
                    }
                }
                Phase::Await(stage, _) => {
                    for item in &stage.items {
                        apply(fix, &mut ledger, next(&mut block), item);
                        posted.retain(|p| p.tx.id() != item.tx.id());
                    }
                }
            }
        }
        // What is still pending ended in no block: the rules refuse it now, by the offer's nonce.
        for item in posted {
            let at = Block {
                height: block.height + 1,
                slot: block.slot + 1,
                finalized: None,
            };
            let said = rules_say(fix, &ledger, at, item);
            assert_eq!(
                said,
                Err("offer_nonce_mismatch".to_owned()),
                "{name}: {}",
                item.operation()
            );
        }
    }
    // The cases' refusals: the race's second taker, the flood's rest, the griefing's blocked swaps.
    let count = |stage: &str| {
        refused_codes
            .iter()
            .filter(|(n, c)| *n == stage && c == "nonce_reserved")
            .count()
    };
    assert_eq!(count("swap-pool-race"), 1);
    assert_eq!(count("swap-pool-flood"), (FLOOD - 1) as usize);
    assert_eq!(count("swap-pool-griefing"), pool::GRIEFS as usize);
    assert_eq!(
        refused_codes.len(),
        1 + (FLOOD - 1) as usize + pool::GRIEFS as usize
    );
    // The asset moved once per confirmed swap: race, replace, flood, and the griefing's second
    // taker; the evicted swap and the replaced one moved nothing.
    let asset = pool_cast.asset(&Ctx {
        dev: &fix.dev,
        cast: &cast,
        seed: SEED,
        tip: fix.activation,
        activation: None,
        source_nonce: 0,
    });
    let held = |who: &heartwood_primitives::Address| balance(&ledger, who, asset);
    assert_eq!(
        held(&pool_cast.makers[0].address),
        pool::MAKER_HOLDS,
        "evict: nothing moved"
    );
    assert_eq!(
        held(&pool_cast.makers[1].address),
        pool::MAKER_HOLDS - pool::GIVE
    );
    assert_eq!(
        held(&pool_cast.makers[2].address),
        pool::MAKER_HOLDS - pool::GIVE
    );
    assert_eq!(
        held(&pool_cast.makers[3].address),
        pool::MAKER_HOLDS - pool::GIVE
    );
    assert_eq!(
        held(&pool_cast.makers[4].address),
        pool::MAKER_HOLDS - pool::GIVE
    );
    assert_eq!(
        held(&pool_cast.takers[0].address),
        pool::GIVE,
        "the race's winner"
    );
    assert_eq!(
        held(&pool_cast.takers[1].address),
        pool::GIVE,
        "the replacement's"
    );
    assert_eq!(
        held(&pool_cast.second.address),
        pool::GIVE,
        "the griefing's second taker"
    );
    for griefer in &pool_cast.griefers {
        assert_eq!(held(&griefer.address), 0, "a displaced swap moved nothing");
    }
}

#[test]
fn a_pool_stage_is_a_function_of_the_seed_and_the_stages_before_it() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let bytes = |name: &str, tip: u32| -> Vec<Vec<u8>> {
        staged(fix, &cast, name, tip)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    let tip = fix.activation + 5;
    assert_eq!(bytes("swap-pool-evict", tip), bytes("swap-pool-evict", tip));
    assert_ne!(
        bytes("swap-pool-evict", tip).first(),
        bytes("swap-pool-race", tip).first()
    );
    assert!(
        staged(fix, &cast, "swap-pool-setup", tip)
            .edge
            .assumes
            .is_empty()
    );
    assert!(
        !staged(fix, &cast, "swap-pool-flood", tip)
            .edge
            .assumes
            .is_empty()
    );
    assert!(
        pool::stage(
            "swap-take",
            &Ctx {
                dev: &fix.dev,
                cast: &cast,
                seed: SEED,
                tip,
                activation: None,
                source_nonce: 0,
            },
            None,
            1
        )
        .is_err()
    );
}

#[test]
fn the_phases_say_what_is_pending_awaited_and_refused() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let tip = fix.activation + 5;
    let shape = |name: &str| -> Vec<&'static str> {
        staged(fix, &cast, name, tip)
            .edge
            .phases
            .iter()
            .map(|p| match p {
                Phase::Confirmed(_) => "confirmed",
                Phase::Refused(_) => "refused",
                Phase::Pending(_) => "pending",
                Phase::Await(..) => "await",
            })
            .collect()
    };
    assert_eq!(shape("swap-pool-evict"), ["pending", "confirmed"]);
    assert_eq!(shape("swap-pool-race"), ["pending", "refused", "await"]);
    assert_eq!(shape("swap-pool-replace"), ["pending", "pending", "await"]);
    assert_eq!(shape("swap-pool-flood"), ["pending", "refused", "await"]);
    let grief = shape("swap-pool-griefing");
    // A wait for a new block first, then two phases a round, the second taker's swap and its wait.
    assert_eq!(grief.len(), 2 * pool::GRIEFS as usize + 3);
    assert_eq!(&grief[..4], ["await", "pending", "refused", "pending"]);
    assert_eq!(&grief[grief.len() - 2..], ["pending", "await"]);
    // The second taker of the griefing case is awaited for fifteen polls, not the long wait.
    let made = staged(fix, &cast, "swap-pool-griefing", tip);
    assert!(matches!(
        made.edge.phases.last(),
        Some(Phase::Await(_, polls)) if *polls == pool::GRIEF_POLLS
    ));
    // The facts a scenario's checks name are printed, each once.
    let labels: Vec<String> = made.facts.iter().map(|f| f.label.clone()).collect();
    assert_eq!(labels, ["pool-grief-first", "pool-grief-second"]);
}

/// A node that answers each submission of the flood's rest with `nonce_reserved` for the first
/// `reserved` of them and `offer_nonce_mismatch` after, and `/account/details` with the maker's
/// nonce `nonce`.
struct FloodNode {
    reserved: usize,
    nonce: u64,
    submitted: Cell<usize>,
    reads: RefCell<usize>,
}

impl Api for FloodNode {
    fn post(&self, route: &str, _body: &str) -> heartwood_txgen::Result<Reply> {
        let status = if route == "/transaction/submit" {
            422
        } else {
            200
        };
        let body = match route {
            "/transaction/submit" => {
                let at = self.submitted.get();
                self.submitted.set(at + 1);
                let code = if at < self.reserved {
                    "nonce_reserved"
                } else {
                    "offer_nonce_mismatch"
                };
                serde_json::json!({ "invalid": [
                    { "index": 0, "error": { "details": { "refusal": code } } } ] })
            }
            "/account/details" => {
                *self.reads.borrow_mut() += 1;
                serde_json::json!({ "block_identifier": { "index": 9 },
                                    "nonce": self.nonce, "mempool_nonce": self.nonce })
            }
            other => panic!("the flood asked {other}"),
        };
        Ok(Reply {
            status,
            body: body.to_string(),
        })
    }
}

#[test]
fn the_flood_accepts_the_offer_nonce_refusal_once_the_makers_nonce_has_moved() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let tip = fix.activation + 10;
    let flood = staged(fix, &cast, "swap-pool-flood", tip);
    let maker = PoolCast::new(SEED, FLOOD).makers[3].address;
    let (_, at) = flood
        .edge
        .assumes
        .iter()
        .find(|(a, _)| *a == maker)
        .expect("the maker is assumed");
    let Some(Phase::Refused(rest)) = flood.edge.phases.get(1) else {
        panic!("the flood's second phase is the refused rest");
    };
    assert_eq!(rest.items.len(), (FLOOD - 1) as usize);
    let pause = |_: Duration| {};
    let report = |_: &heartwood_txgen::plan::Planned, _: &str| {};
    let waited = |_: &AttestWait| {};
    let verdicts = |node: &FloodNode| {
        let runner = Runner {
            api: node,
            network: &fix.dev.name,
            pause: &pause,
            polls: 1,
            report: &report,
            waited: &waited,
        };
        runner.negative(&fix.dev, rest).expect("the negative set")
    };
    // Two swaps are refused while the first is pending, the others once it is in a block.
    let moved = FloodNode {
        reserved: 2,
        nonce: at + 1,
        submitted: Cell::new(0),
        reads: RefCell::new(0),
    };
    let done = verdicts(&moved);
    assert!(done.iter().all(|v| v.agrees()), "{done:?}");
    assert_eq!(done[0].expected, Some("nonce_reserved"));
    assert_eq!(done[2].expected, Some("offer_nonce_mismatch"));
    // One read of the maker's nonce for the whole short set, after the answers.
    assert_eq!(*moved.reads.borrow(), 1);
    // The same answers with the maker's nonce where it was are not the pool's to give.
    let still = FloodNode {
        reserved: 2,
        nonce: *at,
        submitted: Cell::new(0),
        reads: RefCell::new(0),
    };
    let done = verdicts(&still);
    assert_eq!(done.iter().filter(|v| !v.agrees()).count(), done.len() - 2);
}

/// The fee of the transaction in a phase's only item.
fn fee_of(phase: &Phase) -> u128 {
    phase.stage().items[0].tx.unsigned().fee
}

#[test]
fn each_round_of_the_griefing_outbids_the_swap_it_displaces_and_the_second_taker_outbids_the_last()
{
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "swap-pool-griefing", fix.activation + 10);
    // The first phase is the wait for a new block: it has no transaction.
    assert!(matches!(&made.edge.phases[0], Phase::Await(s, p)
        if s.items.is_empty() && *p == pool::GRIEF_START_POLLS));
    let phases = &made.edge.phases[1..];
    let rounds = pool::GRIEFS as usize;
    let mut held = 0;
    let mut senders = Vec::new();
    for round in 0..rounds {
        let (reserve, blocked) = (&phases[2 * round], &phases[2 * round + 1]);
        assert!(matches!(reserve, Phase::Pending(_)) && matches!(blocked, Phase::Refused(_)));
        // A fresh taker's swap of the same offer, paying more than the swap before it.
        let paid = fee_of(reserve);
        assert!(paid > held, "round {round}: {paid} does not outbid {held}");
        held = paid;
        senders.push(reserve.stage().items[0].sender);
        // The second taker pays the floor, not above what is held: nonce_reserved.
        assert_eq!(blocked.stage().items[0].expect, Some("nonce_reserved"));
        assert!(fee_of(blocked) <= paid);
    }
    senders.sort();
    senders.dedup();
    assert_eq!(senders.len(), rounds, "every round has a taker of its own");
    // The same offer in every swap: they share the maker and the offer's nonce.
    let last = &phases[2 * rounds];
    assert!(
        fee_of(last) > held,
        "the second taker outbids the last reserving swap"
    );
    assert!(matches!(&phases[2 * rounds + 1], Phase::Await(_, p) if *p == pool::GRIEF_POLLS));
    assert_eq!(last.stage().items[0].expect, None);
}

/// A node that behaves as the pool does for the griefing case: each reserving swap is admitted
/// (it displaces the one before), each blocked swap of the second taker is refused
/// `nonce_reserved`, and the second taker's last swap is admitted and then confirmed two blocks
/// later. The answers are given in the order the stage posts.
struct GriefNode {
    /// Whether the tip moves before the first post (a new block comes).
    moving: bool,
    pre_reads: Cell<usize>,
    posts: Cell<usize>,
    rounds: usize,
    second: String,
    second_nonce: u64,
    nonces: Vec<(String, u64)>,
    reads_after_last: Cell<usize>,
}

impl Api for GriefNode {
    fn post(&self, route: &str, body: &str) -> heartwood_txgen::Result<Reply> {
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        let reply = |status, body: serde_json::Value| {
            Ok(Reply {
                status,
                body: body.to_string(),
            })
        };
        match route {
            "/transaction/submit" => {
                let at = self.posts.get();
                self.posts.set(at + 1);
                // Even posts of the rounds are the reserving swaps, odd ones the blocked ones.
                if at < 2 * self.rounds && at % 2 == 1 {
                    return reply(
                        422,
                        serde_json::json!({ "invalid": [
                            { "index": 0, "error": { "details": { "refusal": "nonce_reserved" } } } ] }),
                    );
                }
                reply(
                    200,
                    serde_json::json!({ "accepted": [ { "hash": format!("{at:064x}") } ] }),
                )
            }
            "/account/details" => {
                let who = value["account_identifier"]["address"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let last_posted = self.posts.get() > 2 * self.rounds;
                if self.posts.get() == 0 {
                    // Before the first post the wait for a new block reads the tip: 7, then (when a
                    // block comes) 8 from the first read after the assumptions were checked.
                    let read = self.pre_reads.get();
                    self.pre_reads.set(read + 1);
                    let tip = if self.moving && read > self.nonces.len() + 1 {
                        8
                    } else {
                        7
                    };
                    let nonce = self
                        .nonces
                        .iter()
                        .find(|(a, _)| *a == who)
                        .map_or(0, |(_, n)| *n);
                    return reply(
                        200,
                        serde_json::json!({ "block_identifier": { "index": tip },
                                            "nonce": nonce, "mempool_nonce": nonce }),
                    );
                }
                let (mut nonce, mut tip) = (
                    self.nonces
                        .iter()
                        .find(|(a, _)| *a == who)
                        .map_or(0, |(_, n)| *n),
                    10,
                );
                if last_posted {
                    // The first read after the last post is the wait's start; the next ones are
                    // two blocks on, with the second taker's swap confirmed.
                    let read = self.reads_after_last.get();
                    self.reads_after_last.set(read + 1);
                    if read >= 1 {
                        tip = 12;
                        if who == self.second {
                            nonce = self.second_nonce;
                        }
                    }
                }
                reply(
                    200,
                    serde_json::json!({ "block_identifier": { "index": tip },
                                        "nonce": nonce, "mempool_nonce": nonce }),
                )
            }
            other => panic!("the griefing asked {other}"),
        }
    }
}

/// The pool-like node of the griefing case for the stage `made`; its tip moves before the first
/// post when `moving`.
fn grief_node(fix: &Fixture, made: &Staged, moving: bool) -> GriefNode {
    let hrp = fix.dev.hrp();
    let pool_cast = PoolCast::new(SEED, FLOOD);
    let phases = &made.edge.phases;
    let last = phases[1 + 2 * pool::GRIEFS as usize].stage().items[0].clone();
    GriefNode {
        moving,
        posts: Cell::new(0),
        rounds: pool::GRIEFS as usize,
        second: pool_cast.second.address.to_text(hrp),
        second_nonce: last.nonce,
        nonces: made
            .edge
            .assumes
            .iter()
            .map(|(a, n)| (a.to_text(hrp), *n))
            .collect(),
        reads_after_last: Cell::new(0),
        pre_reads: Cell::new(0),
    }
}

#[test]
fn the_griefing_posts_nothing_and_says_so_when_no_new_block_comes_in_the_wait() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "swap-pool-griefing", fix.activation + 10);
    let node = grief_node(fix, &made, false);
    let waited_ticks = Cell::new(0_u32);
    let pause = |_: Duration| waited_ticks.set(waited_ticks.get() + 1);
    let report = |_: &heartwood_txgen::plan::Planned, _: &str| {};
    let waited = |_: &AttestWait| {};
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &pause,
        polls: 3,
        report: &report,
        waited: &waited,
    };
    let said = runner
        .edge_measured(&fix.dev, &made.edge)
        .expect_err("the wait times out")
        .to_string();
    assert!(said.contains("no new block within 24 s"), "{said}");
    assert_eq!(node.posts.get(), 0, "nothing was posted");
    // Three block intervals of half-second ticks.
    assert_eq!(
        u64::from(waited_ticks.get()),
        12 * heartwood_txgen::run::NEW_BLOCK_TICKS_PER_POLL
    );
}

#[test]
fn the_griefing_posts_ten_displacing_swaps_each_with_a_blocked_one_between_and_measures_the_blocks_to_the_forge()
 {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "swap-pool-griefing", fix.activation + 10);
    let node = grief_node(fix, &made, true);
    let order = RefCell::new(Vec::new());
    let pause = |_: Duration| {};
    let report =
        |item: &heartwood_txgen::plan::Planned, _: &str| order.borrow_mut().push(item.nonce);
    let waited = |_: &AttestWait| {};
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &pause,
        polls: 3,
        report: &report,
        waited: &waited,
    };
    let (verdicts, measures) = runner
        .edge_measured(&fix.dev, &made.edge)
        .expect("the stage runs");
    // The ten blocked swaps of the second taker were refused as expected, and nothing else is a verdict.
    assert_eq!(verdicts.len(), pool::GRIEFS as usize);
    assert!(verdicts.iter().all(|v| v.agrees()), "{verdicts:?}");
    // 2 posts a round and the last one.
    assert_eq!(node.posts.get(), 2 * pool::GRIEFS as usize + 1);
    // The blocks from the post of the second taker's swap to its confirmation, within the three the gate allows.
    assert_eq!(measures, [("swap-pool-griefing-second", 2)]);
}

/// A node whose accounts are at the nonces it is given, `/account/details` only.
struct NonceNode {
    nonces: Vec<(String, u64)>,
}

impl Api for NonceNode {
    fn post(&self, route: &str, body: &str) -> heartwood_txgen::Result<Reply> {
        assert_eq!(route, "/account/details");
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        let who = value["account_identifier"]["address"].as_str().unwrap();
        let nonce = self
            .nonces
            .iter()
            .find(|(a, _)| a == who)
            .map_or(0, |(_, n)| *n);
        Ok(Reply {
            status: 200,
            body: serde_json::json!({ "block_identifier": { "index": 9 },
                                      "nonce": nonce, "mempool_nonce": nonce })
            .to_string(),
        })
    }
}

#[test]
fn the_replace_wait_ends_when_either_swap_is_in_a_block_and_gives_up_when_neither_is() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "swap-pool-replace", fix.activation + 10);
    let items: Vec<heartwood_txgen::plan::Planned> = made
        .edge
        .phases
        .iter()
        .filter(|p| matches!(p, Phase::Pending(_)))
        .flat_map(|p| p.stage().items.clone())
        .collect();
    // The first swap and the replacing one, each by a taker of its own.
    assert_eq!(items.len(), 2);
    assert_ne!(items[0].sender, items[1].sender);
    let hrp = fix.dev.hrp();
    let pause = |_: Duration| {};
    let report = |_: &heartwood_txgen::plan::Planned, _: &str| {};
    let waited = |_: &AttestWait| {};
    let wait = |node: &NonceNode| {
        let runner = Runner {
            api: node,
            network: &fix.dev.name,
            pause: &pause,
            polls: 3,
            report: &report,
            waited: &waited,
        };
        runner.confirm_any(&fix.dev, &items, 3)
    };
    // The replacing swap mined: index 1.
    let second = NonceNode {
        nonces: vec![(items[1].sender.to_text(hrp), items[1].nonce)],
    };
    assert_eq!(wait(&second).unwrap(), 1);
    // Or the first (the replacement never reached the forging node): index 0.
    let first = NonceNode {
        nonces: vec![(items[0].sender.to_text(hrp), items[0].nonce)],
    };
    assert_eq!(wait(&first).unwrap(), 0);
    // Neither: an error that says so.
    let none = NonceNode { nonces: Vec::new() };
    assert!(
        wait(&none)
            .unwrap_err()
            .to_string()
            .contains("none of the 2 transactions")
    );
}
