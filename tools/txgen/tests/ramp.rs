//! The ramp's stop logic against a node that is made here: a chain of blocks that a clock makes (the
//! clock is the ramp's own `Env`, so a test of an hour takes no time), a pool with a limit on what a
//! block includes, a limit on what the pool holds, an edge that answers 429, a chain that stalls, a
//! node that exits, a peer that forks. Every stop reason of the plan's list is made to happen and the
//! reason the ramp prints is the one that was made, and the one that is not a failure (`steps-done`)
//! too. The transactions are bytes; what is tested is the logic that decides the benchmark's claim.

use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::rc::Rc;
use std::time::{Duration, Instant};

use heartwood_txgen::api::{Api, Http, Reply};
use heartwood_txgen::ramp::{
    CeilingAction, Config, Direct, Env, Growth, Made, Outcome, PLAN_REASONS, Ramp, Source, Spread,
    StopReason, ceiling_action, counted_refusals, over_refused, running,
};
use heartwood_txgen::rootmix;
use heartwood_txgen::{Error, Result};
use serde_json::{Value, json};

const BLOCK_TIME_MS: u64 = 8_000;
const TX_BYTES: usize = 5_400;

/// The chain, the pool and the faults of one test.
struct World {
    now_ms: Cell<u64>,
    chain: RefCell<Chain>,
    /// The ramp's clock stops the world's: a test that never ends is a bug of the test.
    calls: Cell<u64>,
}

struct Chain {
    height: u32,
    next_block_at: u64,
    /// (timestamp ms, included, payload bytes), the block at height `h` at index `h - 1`.
    blocks: Vec<(u64, u64, u64)>,
    pool: u64,
    max_per_block: u64,
    max_payload: u64,
    payload_fit: Option<u64>,
    pool_cap: u64,
    stall_after: Option<u32>,
    exit_at_ms: Option<u64>,
    limit_from_ms: Option<u64>,
    submit_status: Option<u16>,
    refuse_one_in: Option<u64>,
    refused_so_far: u64,
    config_readable: bool,
    fork_from: Option<u32>,
    unreachable_from_ms: Option<u64>,
    refused_from_ms: Option<u64>,
    submit_unanswered: bool,
    submits: u64,
    limited_answers: u64,
    /// The first `/mempool` read from this time on answers 429, once.
    mempool_limited_from_ms: Option<u64>,
    /// `/network/status` answers 503 between these times (ms).
    status_503_between_ms: Option<(u64, u64)>,
    status_503_answers: u64,
}

impl World {
    fn new(max_per_block: u64) -> Rc<World> {
        Rc::new(World {
            now_ms: Cell::new(0),
            chain: RefCell::new(Chain {
                height: 10,
                next_block_at: BLOCK_TIME_MS,
                blocks: (0..10).map(|h| (h * BLOCK_TIME_MS, 0, 0)).collect(),
                pool: 0,
                max_per_block,
                max_payload: 4 * 1024 * 1024,
                payload_fit: None,
                pool_cap: 15_000,
                stall_after: None,
                exit_at_ms: None,
                limit_from_ms: None,
                submit_status: None,
                refuse_one_in: None,
                refused_so_far: 0,
                config_readable: true,
                fork_from: None,
                unreachable_from_ms: None,
                refused_from_ms: None,
                submit_unanswered: false,
                submits: 0,
                limited_answers: 0,
                mempool_limited_from_ms: None,
                status_503_between_ms: None,
                status_503_answers: 0,
            }),
            calls: Cell::new(0),
        })
    }

    /// Let the blocks the clock has reached be made.
    fn advance(&self) {
        let now = self.now_ms.get();
        let mut chain = self.chain.borrow_mut();
        while now >= chain.next_block_at && chain.stall_after != Some(chain.height) {
            let fit = chain.payload_fit.unwrap_or(u64::MAX);
            let included = chain.pool.min(chain.max_per_block).min(fit);
            chain.pool -= included;
            chain.height += 1;
            let at = chain.next_block_at;
            chain
                .blocks
                .push((at, included, included * TX_BYTES as u64));
            chain.next_block_at += BLOCK_TIME_MS;
        }
        if chain.stall_after == Some(chain.height) {
            // A stalled chain does not make up the blocks it missed when it is let go: it stays.
            chain.next_block_at = now + BLOCK_TIME_MS;
        }
    }

    fn exited(&self) -> bool {
        self.chain
            .borrow()
            .exit_at_ms
            .is_some_and(|at| self.now_ms.get() >= at)
    }
}

/// A node's API over the world; `peer` is another node of the same chain.
struct Node {
    world: Rc<World>,
    peer: bool,
}

fn hash_at(height: u32, fork_from: Option<u32>, peer: bool) -> String {
    if peer && fork_from.is_some_and(|from| height >= from) {
        format!("fork-{height:08x}")
    } else {
        format!("block-{height:08x}")
    }
}

fn status_down(chain: &Chain, now_ms: u64) -> bool {
    chain
        .status_503_between_ms
        .is_some_and(|(from, to)| now_ms >= from && now_ms < to)
}

fn reply(status: u16, body: Value) -> Result<Reply> {
    Ok(Reply {
        status,
        body: body.to_string(),
    })
}

impl Api for Node {
    fn post(&self, route: &str, body: &str) -> Result<Reply> {
        let world = &self.world;
        world.calls.set(world.calls.get() + 1);
        assert!(world.calls.get() < 2_000_000, "the test does not end");
        if !self.peer && world.exited() {
            return Err(Error("connection refused".to_owned()));
        }
        if !self.peer
            && world
                .chain
                .borrow()
                .unreachable_from_ms
                .is_some_and(|at| world.now_ms.get() >= at)
        {
            return Err(Error("timed out".to_owned()));
        }
        if !self.peer
            && world
                .chain
                .borrow()
                .refused_from_ms
                .is_some_and(|at| world.now_ms.get() >= at)
        {
            return Err(Error(
                "calling 127.0.0.1:27669 /network/status: Connection refused (os error 111)"
                    .to_owned(),
            ));
        }
        world.advance();
        let request: Value = serde_json::from_str(body).expect("the ramp sends JSON");
        assert!(
            request.pointer("/network_identifier/network").is_some(),
            "every request names the network"
        );
        let mut chain = world.chain.borrow_mut();
        match route {
            "/network/status" if status_down(&chain, world.now_ms.get()) => {
                chain.status_503_answers += 1;
                reply(503, json!({ "message": "unavailable" }))
            }
            "/network/status" => reply(
                200,
                json!({ "current_block_identifier": { "index": chain.height,
                         "hash": hash_at(chain.height, chain.fork_from, self.peer) } }),
            ),
            "/network/configuration" => {
                if !chain.config_readable {
                    return reply(503, json!({ "message": "unavailable" }));
                }
                reply(
                    200,
                    json!({ "milestone": { "block.maxTransactions": chain.max_per_block,
                        "block.maxPayload": chain.max_payload, "block.maxTransactionBytes": 32768,
                        "blockTime": 8 } }),
                )
            }
            "/block" => {
                let height = request["block_identifier"]["index"]
                    .as_u64()
                    .expect("an index");
                match chain
                    .blocks
                    .get(usize::try_from(height - 1).expect("a height"))
                {
                    Some((at, included, payload)) => reply(
                        200,
                        json!({ "block": {
                            "block_identifier": { "index": height,
                                "hash": hash_at(u32::try_from(height).expect("a height"), chain.fork_from, self.peer) },
                            "timestamp": at,
                            "metadata": { "number_of_transactions": included, "payload_length": payload } } }),
                    ),
                    None => reply(404, json!({ "message": "block_not_found" })),
                }
            }
            "/mempool"
                if chain
                    .mempool_limited_from_ms
                    .is_some_and(|at| world.now_ms.get() >= at) =>
            {
                chain.mempool_limited_from_ms = None;
                reply(
                    429,
                    json!({ "code": 5000, "message": "rate_limited", "retriable": true }),
                )
            }
            "/mempool" => reply(
                200,
                json!({ "transaction_identifiers": [], "total_count": chain.pool }),
            ),
            "/transaction/submit" => {
                chain.submits += 1;
                if chain.submit_unanswered {
                    return Err(Error("timed out".to_owned()));
                }
                if chain
                    .limit_from_ms
                    .is_some_and(|at| world.now_ms.get() >= at)
                {
                    chain.limited_answers += 1;
                    return reply(
                        429,
                        json!({ "code": 5000, "message": "rate_limited", "retriable": true,
                                "details": { "retry_after_seconds": 5 } }),
                    );
                }
                if let Some(status) = chain.submit_status {
                    return reply(status, json!({ "message": "unavailable" }));
                }
                let sent = request["transactions"]
                    .as_array()
                    .expect("transactions")
                    .len() as u64;
                let (mut accepted, mut invalid, mut excess) = (Vec::new(), Vec::new(), Vec::new());
                for position in 0..sent {
                    chain.refused_so_far += 1;
                    if chain
                        .refuse_one_in
                        .is_some_and(|n| chain.refused_so_far.is_multiple_of(n))
                    {
                        invalid.push(json!({ "index": position, "error": { "code": 3000,
                            "message": "transaction_refused", "details": { "refusal": "bad_nonce" } } }));
                    } else if chain.pool >= chain.pool_cap {
                        excess.push(json!({ "transaction_identifier": { "hash": "bb" }, "reason": "pool_full" }));
                    } else {
                        chain.pool += 1;
                        accepted.push(json!({ "hash": "aa" }));
                    }
                }
                let status = if accepted.is_empty() { 422 } else { 200 };
                reply(
                    status,
                    json!({ "accepted": accepted, "invalid": invalid, "excess": excess }),
                )
            }
            other => panic!("the ramp called a route it should not: {other}"),
        }
    }
}

/// The machine and the clock: the world's clock, and the faults of the machine.
struct Machine {
    world: Rc<World>,
    stop: Cell<bool>,
    rss: Cell<u64>,
    rss_from_ms: Cell<u64>,
    store: Cell<u64>,
    free: Cell<Option<u64>>,
}

impl Machine {
    fn new(world: &Rc<World>) -> Machine {
        Machine {
            world: Rc::clone(world),
            stop: Cell::new(false),
            rss: Cell::new(100 * 1024 * 1024),
            rss_from_ms: Cell::new(0),
            store: Cell::new(1024),
            free: Cell::new(Some(500 * 1024 * 1024 * 1024)),
        }
    }
}

impl Env for Machine {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.world.now_ms.get())
    }
    fn unix(&self) -> u64 {
        1_800_000_000 + self.world.now_ms.get() / 1000
    }
    fn sleep(&self, time: Duration) {
        let step = u64::try_from(time.as_millis()).expect("a short wait");
        self.world.now_ms.set(self.world.now_ms.get() + step);
    }
    fn stop_requested(&self) -> bool {
        self.stop.get()
    }
    fn dead(&self) -> Vec<String> {
        if self.world.exited() {
            vec!["n1-relay".to_owned()]
        } else {
            Vec::new()
        }
    }
    fn rss(&self) -> Vec<(String, u64)> {
        let grown = self.world.now_ms.get() >= self.rss_from_ms.get();
        vec![(
            "n2-forger".to_owned(),
            if grown { self.rss.get() } else { 1024 },
        )]
    }
    fn store_bytes(&self) -> u64 {
        self.store.get()
    }
    fn disk_free(&self) -> Option<u64> {
        self.free.get()
    }
}

/// Transactions that are bytes; the failure of the accounts' reads on demand. They come from
/// `senders` accounts in turn: a transaction's first eight bytes are its sender's number, the next
/// eight its nonce (the sender's count so far).
struct Bytes {
    limited_from_ms: Option<(u64, Rc<World>)>,
    made: u64,
    senders: usize,
}

impl Source for Bytes {
    fn batch(&mut self, _tip: u32, count: usize) -> Result<Vec<Made>> {
        if let Some((from, world)) = &self.limited_from_ms
            && world.now_ms.get() >= *from
        {
            return Err(Error("/account/details answered 429: {}".to_owned()));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let sender = (self.made % self.senders as u64) as usize;
            let nonce = self.made / self.senders as u64;
            let mut bytes = vec![7_u8; TX_BYTES];
            bytes[..8].copy_from_slice(&(sender as u64).to_be_bytes());
            bytes[8..16].copy_from_slice(&nonce.to_be_bytes());
            out.push(Made { sender, bytes });
            self.made += 1;
        }
        Ok(out)
    }
}

fn config() -> Config {
    Config {
        start_rate: 4.0,
        growth: Growth::Add(4.0),
        step_blocks: 5,
        steps: 12,
        max_rate: 60.0,
        block_time: 8,
        stall_slots: 3,
        pinned_blocks: 3,
        max_limited_per_step: 5,
        max_refused_percent: 5.0,
        max_failed_calls: 3,
        wall_cap: Duration::from_secs(10_000),
        rss_cap: None,
        disk_cap: None,
        disk_floor: None,
        recover_blocks: 40,
        poll: Duration::from_millis(500),
        hold_at_ceiling: false,
    }
}

/// A run: the outcome and every line printed.
struct Run {
    outcome: Outcome,
    lines: Vec<String>,
}

impl Run {
    fn stops(&self) -> Vec<&String> {
        self.lines
            .iter()
            .filter(|l| l.starts_with("ramp-stop\t"))
            .collect()
    }
}

fn go(world: &Rc<World>, machine: &Machine, peers: bool, cfg: Config, source: &mut Bytes) -> Run {
    let node = Node {
        world: Rc::clone(world),
        peer: false,
    };
    let other = Node {
        world: Rc::clone(world),
        peer: true,
    };
    let mut lines = Vec::new();
    let mut out = |line: &str| lines.push(line.to_owned());
    let outcome = Ramp {
        api: &node,
        peers: if peers {
            vec![&other as &dyn Api]
        } else {
            Vec::new()
        },
        spread: None,
        network: "devnet",
        env: machine,
        source,
        cfg,
        out: &mut out,
    }
    .run()
    .expect("the ramp runs");
    let run = Run { outcome, lines };
    // Whatever the reason, exactly one line says it, and the name is one the plan lists (or the one
    // that is not a failure).
    assert_eq!(run.stops().len(), 1, "{:#?}", run.lines);
    let name = run.outcome.reason.name();
    assert!(
        PLAN_REASONS.contains(&name) || name == "steps-done",
        "{name}"
    );
    assert!(run.stops()[0].starts_with(&format!("ramp-stop\treason {name}\t")));
    run
}

fn fresh(max_per_block: u64) -> (Rc<World>, Machine, Bytes) {
    let world = World::new(max_per_block);
    let machine = Machine::new(&world);
    (
        world,
        machine,
        Bytes {
            limited_from_ms: None,
            made: 0,
            senders: 7,
        },
    )
}

#[test]
fn the_names_of_the_stop_reasons_are_the_plan_s() {
    let all = [
        StopReason::Manual,
        StopReason::WallCap,
        StopReason::NodeExited,
        StopReason::RssCap,
        StopReason::DiskCap,
        StopReason::Diverged,
        StopReason::ChainStalled,
        StopReason::SubmitError,
        StopReason::RateLimited,
        StopReason::PoolFull,
        StopReason::ChainCeiling,
    ];
    let names: Vec<&str> = all.iter().map(|r| r.name()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    let mut plan: Vec<&str> = vec![
        "chain-ceiling",
        "pool-full",
        "rate-limited",
        "submit-error",
        "rss-cap",
        "disk-cap",
        "node-exited",
        "chain-stalled",
        "diverged",
        "wall-cap",
        "manual",
    ];
    plan.sort_unstable();
    assert_eq!(sorted, plan, "the eleven names of plan section 3.5");
    assert_eq!(StopReason::StepsDone.name(), "steps-done");
    assert!(!PLAN_REASONS.contains(&"steps-done"));
}

#[test]
fn the_steps_of_the_schedule_rise_as_asked_and_end_at_the_maximum_or_the_count() {
    let mut cfg = config();
    cfg.start_rate = 4.0;
    cfg.growth = Growth::Add(4.0);
    cfg.max_rate = 14.0;
    assert_eq!(cfg.schedule(), vec![4.0, 8.0, 12.0]);
    cfg.growth = Growth::Mul(2.0);
    cfg.max_rate = 100.0;
    cfg.steps = 4;
    assert_eq!(cfg.schedule(), vec![4.0, 8.0, 16.0, 32.0]);
    cfg.growth = Growth::Add(0.0);
    assert_eq!(
        cfg.schedule(),
        vec![4.0],
        "a rate that does not rise is one step"
    );
    cfg.start_rate = 0.0;
    assert!(cfg.schedule().is_empty());
    assert!(
        (config().per_block(2.5) - 20.0).abs() < 1e-9,
        "2.5 tx/s of 8 s slots is 20 a block"
    );
}

#[test]
fn the_ceiling_is_the_chain_s_own_limit_and_it_is_printed_with_the_node_still_alive() {
    // 150 a block is 18.75 tx/s: the steps of 4, 8, 12 and 16 tx/s (32 to 128 a block) are sustained,
    // the step of 20 tx/s (160 a block) fills the blocks while the pool grows.
    let (world, machine, mut source) = fresh(150);
    let run = go(&world, &machine, false, config(), &mut source);
    let outcome = &run.outcome;
    assert_eq!(outcome.reason, StopReason::ChainCeiling, "{:#?}", run.lines);
    assert!(
        outcome.detail.contains("150 transactions"),
        "{}",
        outcome.detail
    );
    assert_eq!(outcome.ceiling_per_block, Some(150));
    assert_eq!(outcome.sustained().map(|s| s.index), Some(4));
    assert_eq!(outcome.failure_step(), Some(5));
    assert!(
        !outcome.steps[4].complete,
        "the step that met the ceiling is partial"
    );
    let sustained = outcome.sustained().unwrap();
    assert!(sustained.accepted_percent() >= 99.0);
    assert!(
        run.lines
            .iter()
            .any(|l| l.starts_with("ramp-step\tstep 4\t"))
    );
    let summary = run.lines.last().unwrap();
    assert!(
        summary.starts_with("ramp-summary\tstop chain-ceiling\t"),
        "{summary}"
    );
    assert!(summary.contains("150 a block, 18.75 tx/s"), "{summary}");
    assert!(summary.contains("at-protocol-limit yes"), "{summary}");
    assert_eq!(outcome.ceiling_at_limit, Some(true));
    assert!(summary.contains("lower bound on shared host, not a dedicated host"));
    // After the stop: the load is off, the pool drains and the heights advance.
    assert!(outcome.recovery.recovered(), "{:?}", outcome.recovery);
    assert_eq!(outcome.recovery.pool, 0);
    assert_eq!(outcome.recovery.consistent, None, "one node: not checked");
    assert!(
        run.lines
            .iter()
            .any(|l| l.contains("ramp-recovery\talive yes") && l.contains("recovered yes"))
    );
    // Nothing was posted after the stop.
    let submits_at_stop = world.chain.borrow().submits;
    assert!(submits_at_stop > 0);
}

#[test]
fn full_blocks_with_a_pool_that_does_not_grow_are_no_ceiling() {
    // Exactly 150 a block offered: every block is full and the pool stays empty.
    let (world, machine, mut source) = fresh(150);
    let mut cfg = config();
    cfg.start_rate = 18.75;
    cfg.growth = Growth::Add(0.0);
    cfg.steps = 1;
    cfg.step_blocks = 8;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::StepsDone);
    assert!(run.outcome.steps[0].complete);
}

#[test]
fn the_ceiling_is_found_without_the_chain_s_limit_by_blocks_that_hold_the_same_count() {
    let (world, machine, mut source) = fresh(100);
    world.chain.borrow_mut().config_readable = false;
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::ChainCeiling,
        "{:#?}",
        run.lines
    );
    assert_eq!(run.outcome.ceiling_per_block, None);
    assert_eq!(run.outcome.ceiling_at_limit, None);
    assert!(
        run.outcome.detail.contains("unknown number of"),
        "{}",
        run.outcome.detail
    );
}

#[test]
fn blocks_held_below_the_chain_s_limit_are_a_ceiling_that_says_it_is_not_the_protocol_s() {
    // The chain's limit is 150 and 4 MiB; the node includes 100 whatever the pool holds.
    let (world, machine, mut source) = fresh(150);
    world.chain.borrow_mut().payload_fit = Some(100);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::ChainCeiling,
        "{:#?}",
        run.lines
    );
    assert_eq!(run.outcome.ceiling_at_limit, Some(false));
    assert!(
        run.outcome.detail.contains("BELOW the chain's limit"),
        "{}",
        run.outcome.detail
    );
    assert!(
        run.lines.last().unwrap().contains("at-protocol-limit NO"),
        "{:?}",
        run.lines.last()
    );
    assert_eq!(run.outcome.json()["ceiling_at_protocol_limit"], false);
}

#[test]
fn a_raised_limit_moves_the_ceiling_and_the_run_ends_by_its_steps() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 3;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::StepsDone);
    assert_eq!(run.outcome.steps.len(), 3);
    assert_eq!(run.outcome.sustained().map(|s| s.index), Some(3));
    assert!(run.outcome.steps.iter().all(|s| s.complete));
    assert!(run.outcome.recovery.recovered());
    assert_eq!(world.chain.borrow().limited_answers, 0);
}

#[test]
fn a_full_payload_is_a_ceiling_too() {
    // The count limit is far away but a block cannot take another transaction of the largest size:
    // 40 of them fit by payload, the pool grows.
    let (world, machine, mut source) = fresh(10_000);
    {
        let mut chain = world.chain.borrow_mut();
        chain.payload_fit = Some(40);
        chain.max_payload = 40 * TX_BYTES as u64 + 32_767;
    }
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::ChainCeiling,
        "{:#?}",
        run.lines
    );
    assert_eq!(
        run.outcome.sustained().map(|s| s.index),
        Some(1),
        "32 a block fit, 64 do not"
    );
    assert!(
        run.outcome.detail.contains("payload"),
        "{}",
        run.outcome.detail
    );
}

#[test]
fn an_edge_that_answers_429_ends_the_ramp_as_rate_limited_after_the_limit() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().limit_from_ms = Some(6 * BLOCK_TIME_MS);
    let mut cfg = config();
    cfg.max_limited_per_step = 3;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::RateLimited,
        "{:#?}",
        run.lines
    );
    let step = run.outcome.steps.last().unwrap();
    assert_eq!(
        step.limited, 4,
        "the fourth answer is above the three allowed"
    );
    assert!(step.unsent > 0);
    assert!(!step.complete);
    assert_eq!(world.chain.borrow().limited_answers, 4);
    assert!(run.outcome.detail.contains("429"));
    assert!(
        run.outcome.recovery.recovered(),
        "the load is off: {:?}",
        run.outcome.recovery
    );
}

#[test]
fn a_429_below_the_limit_does_not_stop_the_ramp() {
    let (world, machine, mut source) = fresh(5_000);
    // Only the blocks of one stretch are limited: 2 answers, then served.
    world.chain.borrow_mut().limit_from_ms = Some(6 * BLOCK_TIME_MS);
    let mut cfg = config();
    cfg.max_limited_per_step = 100;
    cfg.steps = 2;
    cfg.step_blocks = 4;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::StepsDone);
    assert!(run.outcome.steps.iter().map(|s| s.limited).sum::<u64>() >= 1);
}

#[test]
fn a_429_of_the_account_reads_counts_like_one_of_a_submission() {
    let (world, machine, _) = fresh(5_000);
    let mut source = Bytes {
        limited_from_ms: Some((4 * BLOCK_TIME_MS, Rc::clone(&world))),
        made: 0,
        senders: 7,
    };
    let mut cfg = config();
    cfg.max_limited_per_step = 2;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::RateLimited,
        "{:#?}",
        run.lines
    );
}

#[test]
fn a_chain_that_stops_making_blocks_is_stalled_after_three_slots() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().stall_after = Some(14);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::ChainStalled,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("no new block for 24 s"),
        "{}",
        run.outcome.detail
    );
    assert!(
        run.outcome.detail.contains("block 14"),
        "{}",
        run.outcome.detail
    );
    // A chain that is still stalled has not recovered: the heights do not advance.
    assert!(!run.outcome.recovery.heights_advance);
    assert!(!run.outcome.recovery.recovered());
    assert!(
        run.lines
            .iter()
            .any(|l| l.contains("heights-advance NO") && l.contains("recovered NO"))
    );
}

#[test]
fn a_node_that_exits_is_named_with_the_process_and_the_recovery_says_it_is_not_alive() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().exit_at_ms = Some(9 * BLOCK_TIME_MS);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::NodeExited,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("n1-relay"),
        "{}",
        run.outcome.detail
    );
    assert!(!run.outcome.recovery.alive);
    assert!(!run.outcome.recovery.recovered());
    assert!(run.lines.iter().any(|l| l.contains("alive NO")));
}

#[test]
fn an_api_that_answers_nothing_while_every_process_runs_is_not_called_an_exit() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().unreachable_from_ms = Some(9 * BLOCK_TIME_MS);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::ChainStalled,
        "{:#?}",
        run.lines
    );
    // Not after three reads: after no new block for three slots as well.
    assert!(
        run.outcome.detail.contains("did not answer")
            && run.outcome.detail.contains("reads in a row")
            && run
                .outcome
                .detail
                .contains("no new block was seen for 24 s"),
        "{}",
        run.outcome.detail
    );
}

#[test]
fn three_failed_reads_inside_one_slot_do_not_stop_a_chain_that_still_makes_blocks() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().status_503_between_ms =
        Some((20 * BLOCK_TIME_MS, 20 * BLOCK_TIME_MS + 1_600));
    let run = go(&world, &machine, false, config(), &mut source);
    assert!(
        world.chain.borrow().status_503_answers >= 3,
        "the fault was not made: {}",
        world.chain.borrow().status_503_answers
    );
    assert_eq!(
        run.outcome.reason,
        StopReason::StepsDone,
        "{:#?}",
        run.lines
    );
}

#[test]
fn a_429_on_the_pool_read_does_not_count_a_block_twice() {
    let steps = |limited: bool| {
        let (world, machine, mut source) = fresh(5_000);
        if limited {
            world.chain.borrow_mut().mempool_limited_from_ms = Some(4 * BLOCK_TIME_MS);
        }
        let mut cfg = config();
        cfg.steps = 3;
        let run = go(&world, &machine, false, cfg, &mut source);
        assert_eq!(
            run.outcome.reason,
            StopReason::StepsDone,
            "{:#?}",
            run.lines
        );
        assert_eq!(
            world.chain.borrow().mempool_limited_from_ms,
            None,
            "the 429 was not made"
        );
        run.outcome
    };
    let clean = steps(false);
    let hit = steps(true);
    assert_eq!(hit.steps.iter().map(|s| s.limited).sum::<u64>(), 1);
    let entries = |o: &Outcome| o.steps.iter().map(|s| s.included.len()).sum::<usize>();
    let bytes = |o: &Outcome| {
        o.steps
            .iter()
            .map(|s| s.included_bytes.len())
            .sum::<usize>()
    };
    let drift = |o: &Outcome| o.steps.iter().map(|s| s.drift_ms.len()).sum::<usize>();
    let total = |o: &Outcome| o.steps.iter().flat_map(|s| s.included.iter()).sum::<u64>();
    assert_eq!(entries(&hit), entries(&clean));
    assert_eq!(bytes(&hit), bytes(&clean));
    assert_eq!(drift(&hit), drift(&clean));
    assert_eq!(total(&hit), total(&clean));
}

#[test]
fn an_api_that_refuses_connections_is_an_exit_even_when_no_process_list_was_given() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().refused_from_ms = Some(9 * BLOCK_TIME_MS);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::NodeExited,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("refuses connections"),
        "{}",
        run.outcome.detail
    );
    assert!(!run.outcome.recovery.recovered());
}

#[test]
fn submissions_that_get_no_answer_end_as_a_submit_error_and_the_unsent_are_counted() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().submit_unanswered = true;
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::SubmitError,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("3 submissions in a row failed"),
        "{}",
        run.outcome.detail
    );
    // Only one call a block is made to a node that does not answer: the rest of the batch is not sent.
    assert_eq!(world.chain.borrow().submits, 3);
    let step = run.outcome.steps.last().unwrap();
    assert_eq!(step.accepted, 0);
    assert_eq!(
        step.unsent, step.offered,
        "all of it was offered and none admitted"
    );
}

#[test]
fn a_pool_that_does_not_admit_valid_transactions_is_pool_full() {
    let (world, machine, mut source) = fresh(150);
    world.chain.borrow_mut().pool_cap = 60;
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(run.outcome.reason, StopReason::PoolFull, "{:#?}", run.lines);
    assert!(
        run.outcome.detail.contains("pool_full"),
        "{}",
        run.outcome.detail
    );
    assert!(run.outcome.steps.last().unwrap().pool_full > 0);
}

#[test]
fn a_node_that_fails_every_submission_is_a_submit_error_after_three_in_a_row() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().submit_status = Some(500);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::SubmitError,
        "{:#?}",
        run.lines
    );
    assert!(run.outcome.detail.contains("500"), "{}", run.outcome.detail);
    assert_eq!(world.chain.borrow().submits, 3);
}

#[test]
fn valid_transactions_refused_above_the_share_are_a_submit_error_at_the_step_s_end() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().refuse_one_in = Some(5);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::SubmitError,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("refused"),
        "{}",
        run.outcome.detail
    );
    assert!(run.outcome.steps[0].refused.contains_key("bad_nonce"));
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().refuse_one_in = Some(50);
    let mut cfg = config();
    cfg.steps = 2;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::StepsDone,
        "2 % refused is under the 5 %"
    );
}

#[test]
fn memory_above_the_cap_is_an_rss_cap_and_names_the_process() {
    let (world, machine, mut source) = fresh(5_000);
    machine.rss.set(3 * 1024 * 1024 * 1024);
    machine.rss_from_ms.set(5 * BLOCK_TIME_MS);
    let mut cfg = config();
    cfg.rss_cap = Some(2 * 1024 * 1024 * 1024);
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::RssCap, "{:#?}", run.lines);
    assert!(
        run.outcome.detail.contains("n2-forger"),
        "{}",
        run.outcome.detail
    );
}

#[test]
fn stores_over_the_cap_and_a_disk_under_the_floor_are_each_a_disk_cap() {
    let (world, machine, mut source) = fresh(5_000);
    machine.store.set(10 * 1024 * 1024 * 1024);
    let mut cfg = config();
    cfg.disk_cap = Some(5 * 1024 * 1024 * 1024);
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::DiskCap);
    assert!(run.outcome.detail.contains("stores hold"));
    let (world, machine, mut source) = fresh(5_000);
    machine.free.set(Some(10 * 1024 * 1024 * 1024));
    let mut cfg = config();
    cfg.disk_floor = Some(25 * 1024 * 1024 * 1024);
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::DiskCap);
    assert!(run.outcome.detail.contains("under the floor"));
    // A disk that cannot be read is not a stop.
    let (world, machine, mut source) = fresh(5_000);
    machine.free.set(None);
    let mut cfg = config();
    cfg.disk_floor = Some(25 * 1024 * 1024 * 1024);
    cfg.steps = 1;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::StepsDone);
}

#[test]
fn the_wall_clock_and_the_stop_file_end_the_ramp_with_their_own_reasons() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.wall_cap = Duration::from_secs(100);
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::WallCap, "{:#?}", run.lines);
    assert!(run.outcome.detail.contains("100 s"));
    let (world, machine, mut source) = fresh(5_000);
    machine.stop.set(true);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(run.outcome.reason, StopReason::Manual);
    assert!(run.outcome.steps.last().is_some_and(|s| !s.complete));
}

#[test]
fn two_nodes_that_show_different_blocks_are_diverged_and_agreement_is_checked_after_the_load() {
    let (world, machine, mut source) = fresh(5_000);
    world.chain.borrow_mut().fork_from = Some(20);
    let run = go(&world, &machine, true, config(), &mut source);
    assert_eq!(run.outcome.reason, StopReason::Diverged, "{:#?}", run.lines);
    assert!(
        run.outcome.detail.contains("block-") && run.outcome.detail.contains("fork-"),
        "{}",
        run.outcome.detail
    );
    assert_eq!(run.outcome.recovery.consistent, Some(false));
    assert!(!run.outcome.recovery.recovered());
    // Nodes that agree: recovered, and the agreement was checked.
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 2;
    let run = go(&world, &machine, true, cfg, &mut source);
    assert_eq!(run.outcome.reason, StopReason::StepsDone);
    assert_eq!(run.outcome.recovery.consistent, Some(true));
    assert!(run.outcome.recovery.recovered());
}

#[test]
fn a_step_prints_its_figures_and_the_outcome_is_json_for_the_driver() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 2;
    let run = go(&world, &machine, false, cfg, &mut source);
    let step = run
        .lines
        .iter()
        .find(|l| l.starts_with("ramp-step\tstep 1\t"))
        .unwrap();
    for part in [
        "rate 4.00 tx/s",
        "offered ",
        "accepted ",
        "included ",
        "pool-end",
        "limited 0",
        "refused none",
        "submit-ms p50",
        "B/s",
        "drift-ms-max",
        "complete",
    ] {
        assert!(step.contains(part), "{part}: {step}");
    }
    let json = run.outcome.json();
    assert_eq!(json["stop_reason"], "steps-done");
    assert_eq!(json["steps"].as_array().unwrap().len(), 2);
    let first = &json["steps"][0];
    assert_eq!(first["offered"], 5 * 32);
    assert_eq!(first["accepted"], 5 * 32);
    assert!(first["start_unix"].as_u64().unwrap() >= 1_800_000_000);
    assert!(first["end_unix"].as_u64().unwrap() >= first["start_unix"].as_u64().unwrap());
    assert_eq!(json["sustained_step"], 2);
    assert_eq!(json["recovery"]["recovered"], true);
    assert_eq!(
        json["note"],
        "lower bound on shared host, not a dedicated host"
    );
    assert!(first["offered_bytes_per_s"].as_f64().unwrap() > 0.0);
    // 32 transactions of 5,400 bytes a block admitted: the bytes are what the transactions held.
    assert!(first["included_bytes_per_s"].as_f64().unwrap() > 0.0);
}

#[test]
fn the_json_of_a_step_has_the_keys_the_driver_reads() {
    // tools/retest/lib/ramp.py joins these keys with the sampler's file: a test of that file lists the same.
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 1;
    let run = go(&world, &machine, false, cfg, &mut source);
    let json = run.outcome.json();
    let mut keys: Vec<&str> = json["steps"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "accepted",
            "accepted_bytes_per_s",
            "accepted_percent",
            "accepted_tps",
            "blocks",
            "complete",
            "drift_ms_max",
            "end_unix",
            "included_bytes_per_s",
            "included_per_block",
            "included_tps",
            "limited",
            "offered",
            "offered_bytes_per_s",
            "offered_tps",
            "pool_end",
            "pool_full",
            "pool_max",
            "rate_tps",
            "refused",
            "seconds",
            "sender_pool_limit",
            "start_unix",
            "step",
            "submit_ms_p50",
            "submit_ms_p99",
            "unsent"
        ]
    );
    let mut top: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        [
            "block_time_s",
            "ceiling_at_protocol_limit",
            "ceiling_per_block",
            "ceiling_tps",
            "detail",
            "failure_step",
            "max_payload",
            "max_transaction_bytes",
            "note",
            "recovery",
            "steps",
            "stop_reason",
            "sustained_bytes_per_s",
            "sustained_step",
            "sustained_tps"
        ]
    );
}

#[test]
fn the_fractions_of_a_block_are_carried_so_that_the_offer_is_the_rate_asked_for() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.start_rate = 0.3; // 2.4 a block
    cfg.steps = 1;
    cfg.step_blocks = 10;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert_eq!(run.outcome.steps[0].offered, 24);
}

#[test]
fn a_process_is_running_unless_it_is_gone_or_a_zombie() {
    let proc = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ramp-proc");
    for (pid, state) in [(10_u32, "S"), (11, "Z"), (12, "R")] {
        let dir = proc.join(pid.to_string());
        std::fs::create_dir_all(&dir).expect("a process");
        std::fs::write(
            dir.join("stat"),
            format!("{pid} (heart (wood) x) {state} 1 1 1 0\n"),
        )
        .expect("stat");
    }
    assert!(running(&proc, 10));
    assert!(!running(&proc, 11), "a zombie");
    assert!(running(&proc, 12));
    assert!(!running(&proc, 99), "not there");
}

#[test]
fn the_transport_of_the_ramp_returns_a_429_at_once_and_does_not_wait_it_out() {
    // The generator's own transport waits the seconds a 429 names and asks again; the ramp counts the
    // answer instead, so that the number of 429s is what it measures.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let node = listener.local_addr().expect("an address");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a client");
        let mut seen = [0_u8; 4096];
        let n = stream.read(&mut seen).expect("a request");
        assert!(String::from_utf8_lossy(&seen[..n]).starts_with("POST /api/x HTTP/1.1"));
        let body = r#"{"code":5000,"message":"rate_limited","retriable":true,"details":{"retry_after_seconds":50}}"#;
        let answer = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(answer.as_bytes()).expect("an answer");
    });
    let direct = Direct(Http {
        node,
        timeout: Duration::from_secs(5),
    });
    let started = Instant::now();
    let answer = direct.post("/x", "{}").expect("an answer");
    assert_eq!(answer.status, 429);
    assert!(answer.body.contains("retry_after_seconds"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no wait of 50 s"
    );
    server.join().expect("the server ends");
}

/// A relay of a spread run: a node of the world that counts the submissions it is asked for and can
/// be made to answer none.
struct Relay {
    inner: Node,
    submits: Cell<u64>,
    dead: bool,
    /// The (sender, nonce) of every transaction it was sent, in the order they came.
    got: RefCell<Vec<(u64, u64)>>,
}

impl Relay {
    fn new(world: &Rc<World>, dead: bool) -> Relay {
        Relay {
            inner: Node {
                world: Rc::clone(world),
                peer: false,
            },
            submits: Cell::new(0),
            dead,
            got: RefCell::new(Vec::new()),
        }
    }
}

impl Api for Relay {
    fn post(&self, route: &str, body: &str) -> Result<Reply> {
        if route == "/transaction/submit" {
            self.submits.set(self.submits.get() + 1);
            let request: Value = serde_json::from_str(body).expect("the ramp sends JSON");
            for entry in request["transactions"].as_array().expect("transactions") {
                // Only the first sixteen bytes are read: the sender's number and the nonce.
                let text = entry["signed_transaction"].as_str().expect("hex");
                let number = |at: usize| {
                    (at..at + 8).fold(0_u64, |n, i| {
                        n << 8 | u64::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex")
                    })
                };
                self.got.borrow_mut().push((number(0), number(8)));
            }
            if self.dead {
                return Err(Error("connection reset by peer".to_owned()));
            }
        }
        self.inner.post(route, body)
    }
}

fn spread_run(machine: &Machine, cfg: Config, source: &mut Bytes, relays: &[Relay]) -> Run {
    let mut lines = Vec::new();
    let mut out = |line: &str| lines.push(line.to_owned());
    let spread = Spread {
        names: (1..=relays.len()).map(|n| format!("r{n}")).collect(),
        others: relays[1..].iter().map(|r| r as &dyn Api).collect(),
    };
    let outcome = Ramp {
        api: &relays[0],
        peers: Vec::new(),
        spread: Some(spread),
        network: "devnet",
        env: machine,
        source,
        cfg,
        out: &mut out,
    }
    .run()
    .expect("the ramp runs");
    Run { outcome, lines }
}

fn field(line: &str, key: &str) -> u64 {
    line.split('\t')
        .find_map(|part| part.strip_prefix(key)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no number for {key} in {line}"))
}

#[test]
fn a_single_relay_prints_no_relay_line_and_the_json_has_no_relays() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 2;
    let run = go(&world, &machine, false, cfg, &mut source);
    assert!(run.lines.iter().all(|l| !l.starts_with("ramp-relay")));
    assert!(run.outcome.json().get("relays").is_none());
    assert!(run.lines.last().unwrap().starts_with("ramp-summary\t"));
}

#[test]
fn the_senders_share_the_relays_and_each_relay_is_counted() {
    let (world, machine, mut source) = fresh(5_000);
    let mut cfg = config();
    cfg.steps = 3;
    let relays = [
        Relay::new(&world, false),
        Relay::new(&world, false),
        Relay::new(&world, false),
    ];
    let run = spread_run(&machine, cfg, &mut source, &relays);
    assert_eq!(
        run.outcome.reason,
        StopReason::StepsDone,
        "{:#?}",
        run.lines
    );
    let rows: Vec<&String> = run
        .lines
        .iter()
        .filter(|l| l.starts_with("ramp-relay\t"))
        .collect();
    assert_eq!(rows.len(), 3, "{:#?}", run.lines);
    for (n, row) in rows.iter().enumerate() {
        assert!(
            row.starts_with(&format!("ramp-relay\tr{}\t", n + 1)),
            "{row}"
        );
        assert_eq!(field(row, "submissions"), relays[n].submits.get(), "{row}");
        assert!(relays[n].submits.get() > 0);
        assert_eq!(field(row, "errors"), 0);
        assert_eq!(field(row, "limited"), 0);
        assert!(!row.contains("last-error"), "{row}");
    }
    let offered: Vec<u64> = rows.iter().map(|r| field(r, "offered")).collect();
    // Seven senders over three relays: senders 0, 3, 6 are the first relay's, 1 and 4 the second's,
    // 2 and 5 the third's.
    assert!(offered[1] > 0 && offered[2] > 0, "{offered:?}");
    assert!(
        offered[0] > offered[1] && offered[0] > offered[2],
        "{offered:?}"
    );
    for (n, relay) in relays.iter().enumerate() {
        assert_eq!(relay.got.borrow().len() as u64, offered[n]);
    }
    let total: u64 = run.outcome.steps.iter().map(|s| s.offered).sum();
    assert_eq!(offered.iter().sum::<u64>(), total);
    let accepted: u64 = rows.iter().map(|r| field(r, "accepted")).sum();
    assert_eq!(
        accepted,
        run.outcome.steps.iter().map(|s| s.accepted).sum::<u64>()
    );
    // The summary stays the last line, after the relay rows; the JSON names the relays.
    let at = |prefix: &str| {
        run.lines
            .iter()
            .position(|l| l.starts_with(prefix))
            .unwrap()
    };
    assert!(at("ramp-relay\t") > at("ramp-recovery\t"));
    assert_eq!(at("ramp-summary\t"), run.lines.len() - 1);
    let json = run.outcome.json();
    let listed = json["relays"].as_array().expect("relays");
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[1]["relay"], "r2");
    assert_eq!(listed[1]["offered"], offered[1]);
}

#[test]
fn a_relay_that_answers_nothing_is_named_with_its_errors_and_ends_the_ramp() {
    let (world, machine, mut source) = fresh(5_000);
    let relays = [
        Relay::new(&world, false),
        Relay::new(&world, true),
        Relay::new(&world, false),
    ];
    let run = spread_run(&machine, config(), &mut source, &relays);
    assert_eq!(
        run.outcome.reason,
        StopReason::SubmitError,
        "{:#?}",
        run.lines
    );
    let row = |n: u8| {
        run.lines
            .iter()
            .find(|l| l.starts_with(&format!("ramp-relay\tr{n}\t")))
            .unwrap_or_else(|| panic!("no row for r{n}: {:#?}", run.lines))
    };
    assert!(field(row(2), "errors") >= 3, "{}", row(2));
    assert!(
        row(2).contains("last-error connection reset by peer"),
        "{}",
        row(2)
    );
    assert_eq!(field(row(1), "errors"), 0);
    assert_eq!(field(row(3), "errors"), 0);
    assert!(run.outcome.detail.contains("r2"), "{}", run.outcome.detail);
}

#[test]
fn a_sender_posts_to_one_relay_only_and_every_relay_has_senders() {
    let (world, machine, mut source) = fresh(5_000);
    source.senders = 5;
    let mut cfg = config();
    cfg.steps = 4;
    let relays = [
        Relay::new(&world, false),
        Relay::new(&world, false),
        Relay::new(&world, false),
    ];
    let run = spread_run(&machine, cfg, &mut source, &relays);
    assert_eq!(
        run.outcome.reason,
        StopReason::StepsDone,
        "{:#?}",
        run.lines
    );
    let mut home: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    for (n, relay) in relays.iter().enumerate() {
        let got = relay.got.borrow();
        assert!(!got.is_empty(), "relay {n} got no sender");
        for (sender, _) in got.iter() {
            let relay_of = *home.entry(*sender).or_insert(n);
            assert_eq!(
                relay_of, n,
                "sender {sender} posted to relays {relay_of} and {n}"
            );
            assert_eq!(
                *sender as usize % 3,
                n,
                "the sender's number modulo the relays"
            );
        }
        // One sender's nonces reach its relay in order, none missing.
        for sender in got
            .iter()
            .map(|(s, _)| *s)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let nonces: Vec<u64> = got
                .iter()
                .filter(|(s, _)| *s == sender)
                .map(|(_, n)| *n)
                .collect();
            let expected: Vec<u64> = (0..nonces.len() as u64).collect();
            assert_eq!(nonces, expected, "sender {sender}");
        }
    }
    assert_eq!(home.len(), 5, "every sender posted: {home:?}");
}

fn holding() -> Config {
    let mut cfg = config();
    cfg.hold_at_ceiling = true;
    cfg
}

#[test]
fn the_stop_decision_holds_at_the_ceiling_only_when_asked_and_logs_it_once() {
    assert_eq!(ceiling_action(false, false), CeilingAction::Stop);
    assert_eq!(ceiling_action(false, true), CeilingAction::Stop);
    assert_eq!(ceiling_action(true, false), CeilingAction::Log);
    assert_eq!(ceiling_action(true, true), CeilingAction::Continue);
}

#[test]
fn the_clean_refusals_leave_the_percent_only_when_holding() {
    let mut refused = std::collections::BTreeMap::new();
    refused.insert("pool_full".to_owned(), 90_u64);
    refused.insert("sender_pool_limit".to_owned(), 10_u64);
    assert_eq!(counted_refusals(&refused, true), 0);
    assert_eq!(counted_refusals(&refused, false), 100);
    assert!(!over_refused(&refused, 1_000, 5.0, true));
    assert!(over_refused(&refused, 1_000, 5.0, false));
    refused.insert("bad_nonce".to_owned(), 51_u64);
    assert!(
        over_refused(&refused, 1_000, 5.0, true),
        "5.1 % of bad_nonce stops"
    );
    refused.insert("bad_nonce".to_owned(), 50_u64);
    assert!(
        !over_refused(&refused, 1_000, 5.0, true),
        "5.0 % is not above 5.0"
    );
    assert!(
        !over_refused(&refused, 0, 5.0, true),
        "nothing offered, nothing refused"
    );
}

#[test]
fn holding_at_the_ceiling_prints_one_ramp_ceiling_line_and_posts_through_every_step() {
    let (world, machine, mut source) = fresh(150);
    let run = go(&world, &machine, false, holding(), &mut source);
    let outcome = &run.outcome;
    assert_eq!(outcome.reason, StopReason::StepsDone, "{:#?}", run.lines);
    assert_eq!(
        outcome.steps.len(),
        12,
        "every step of the plan was offered"
    );
    assert!(outcome.steps.iter().all(|s| s.complete));
    let ceilings: Vec<&String> = run
        .lines
        .iter()
        .filter(|l| l.starts_with("ramp-ceiling\t"))
        .collect();
    assert_eq!(ceilings.len(), 1, "{ceilings:?}");
    let line = ceilings[0];
    for part in ["step 5", "150/pool", "pool ", "150 transactions"] {
        assert!(line.contains(part), "{part}: {line}");
    }
    let json = outcome.json();
    assert_eq!(json["ceiling_step"], 5);
    assert_eq!(json["hold_at_ceiling"], true);
    assert!(
        run.lines.last().unwrap().contains("ceiling-step 5"),
        "{:?}",
        run.lines.last()
    );
    // Every step line has the pool at its end and the largest the pool had in the step.
    let last = run
        .lines
        .iter()
        .find(|l| l.starts_with("ramp-step\tstep 12\t"))
        .unwrap();
    assert!(
        last.contains("pool-end ") && last.contains("pool-max "),
        "{last}"
    );
    let pool_max = json["steps"][11]["pool_max"].as_u64().unwrap();
    assert!(pool_max >= json["steps"][11]["pool_end"].as_u64().unwrap());
    assert!(
        pool_max > 1_000,
        "the pool grew past the ceiling: {pool_max}"
    );
}

#[test]
fn without_holding_the_ceiling_still_stops_and_prints_no_ramp_ceiling_line() {
    let (world, machine, mut source) = fresh(150);
    let run = go(&world, &machine, false, config(), &mut source);
    assert_eq!(run.outcome.reason, StopReason::ChainCeiling);
    assert!(!run.lines.iter().any(|l| l.starts_with("ramp-ceiling\t")));
    assert!(!run.lines.last().unwrap().contains("ceiling-step"));
}

#[test]
fn holding_counts_the_pool_full_refusals_per_step_and_does_not_stop_for_them() {
    let (world, machine, mut source) = fresh(150);
    world.chain.borrow_mut().pool_cap = 60;
    let run = go(&world, &machine, false, holding(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::StepsDone,
        "{:#?}",
        run.lines
    );
    assert_eq!(run.outcome.steps.len(), 12);
    let full: u64 = run.outcome.steps.iter().map(|s| s.pool_full).sum();
    assert!(full > 1_000, "the clean refusals were counted: {full}");
    let line = run
        .lines
        .iter()
        .find(|l| l.starts_with("ramp-step\tstep 12\t"))
        .unwrap();
    assert!(!line.contains("excess pool_full 0 "), "{line}");
    assert!(
        line.contains("refused none"),
        "pool_full is not a refusal with a code: {line}"
    );
}

#[test]
fn holding_still_stops_for_a_bad_nonce_above_the_percent() {
    let (world, machine, mut source) = fresh(150);
    world.chain.borrow_mut().pool_cap = 60;
    world.chain.borrow_mut().refuse_one_in = Some(10);
    let run = go(&world, &machine, false, holding(), &mut source);
    assert_eq!(
        run.outcome.reason,
        StopReason::SubmitError,
        "{:#?}",
        run.lines
    );
    assert!(
        run.outcome.detail.contains("refused"),
        "{}",
        run.outcome.detail
    );
    assert!(run.outcome.steps.len() < 12);
}

/// The words of the stage's load: one step at the rate, a step length that never ends by itself, and
/// the row's time left as the wall cap.
fn harness_load(rate: f64, wall_cap_s: u64) -> Config {
    Config {
        start_rate: rate,
        growth: Growth::Add(1.0),
        step_blocks: 100_000,
        steps: 1,
        max_rate: rate,
        wall_cap: Duration::from_secs(wall_cap_s),
        ..config()
    }
}

#[test]
fn a_load_with_a_step_that_never_ends_is_offered_no_more_than_its_wall_cap_allows() {
    // 3 tx/s for 900 s: about 2,700 transactions, and 12 senders carry that.
    let cfg = harness_load(3.0, 900);
    let total = cfg.offered_total();
    assert_eq!(total, 2_700);
    assert!(rootmix::guard_budget(12, total).is_ok());
    // The top of the plan's loads: 6 tx/s for 6,000 s.
    let top = harness_load(6.0, 6_000).offered_total();
    assert_eq!(top, 36_000);
    assert!(rootmix::guard_budget(12, top).is_ok());
}

#[test]
fn a_load_with_no_wall_cap_to_speak_of_is_still_offered_the_whole_step() {
    // A cap of a year does not bound the step: 3 tx/s x 8 s x 100,000 blocks, refused over 12 senders.
    let cfg = harness_load(3.0, 365 * 24 * 3_600);
    let total = cfg.offered_total();
    assert_eq!(total, 2_400_000);
    let refused = rootmix::guard_budget(12, total).expect_err("12 senders cannot carry it");
    assert!(refused.0.contains("--senders"), "{}", refused.0);
}

#[test]
fn a_wall_cap_over_the_budget_is_refused() {
    // 3 tx/s for 100,000 s is 300,000 transactions: above what 12 senders are paid for.
    let total = harness_load(3.0, 100_000).offered_total();
    assert_eq!(total, 300_000);
    assert!(rootmix::guard_budget(12, total).is_err());
}

#[test]
fn the_cap_follows_the_schedule_s_highest_rate_and_never_adds_to_the_offer() {
    // Short steps: the schedule's own offer is below the cap's and stays the figure.
    let mut cfg = config();
    cfg.wall_cap = Duration::from_secs(1_000_000);
    let schedule: f64 = cfg.schedule().iter().map(|r| r * 8.0 * 5.0).sum();
    assert_eq!(cfg.offered_total(), schedule.ceil() as u64);
    // A rising schedule (4 to 48 tx/s): the cap is at its highest rate.
    cfg.wall_cap = Duration::from_secs(100);
    assert_eq!(cfg.offered_total(), 4_800);
}
