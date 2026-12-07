//! The flood arm of S-ID-L17: the nodes that host the next forgers of a round are loaded with
//! well-formed requests from ordinary clients, and the chain is read for the slots it missed.
//!
//! What the flood is. Many client connections, at a fixed rate, send the read requests of the
//! public node API that any wallet or explorer sends (`/network/status`, `/block`,
//! `/validator/list`, `/round/validators`, `/mempool`, `/asset`, `/account/balance`), each a
//! complete, valid request for a block or an account that exists. The scenario's own steps add the
//! valid transactions of the transaction generator beside it. Nothing here builds a malformed,
//! oversized, replayed or tampered message, speaks the peer protocol, or uses an attack tool: it is
//! the traffic a crowd of normal clients could send, and the node answers each request with a
//! status (200, or 429 when its edge limits the client) that the flood counts.
//!
//! Whom it loads. The flood is cut into waves of one slot (8 s). In each wave the targets are the
//! nodes that host the validators scheduled for the next `ahead` slots, read from the round's
//! snapshot and the forging order of the specification. In the sentry layout the private relay's
//! address is not one that clients reach (the strict form of the sentry recipe): the clients of a
//! validator behind sentries are the sentries' clients, so the wave aimed at the private node's
//! validators loads its sentries instead.
//!
//! Records. The flood returns a [`FloodReport`]: the waves (slot, the hosts of the next forgers,
//! the nodes actually loaded), and per loaded node the requests sent and what they were answered
//! with. The missed slots and the forge counts per arm are read from the chain afterwards
//! ([`super::flood_figures`]); the resource figures of the nodes are sampled all through the run
//! by [`super::flood_resources`].
//!
//! Whose requests they are. The node limits a client by its remote address, and a connection that
//! chooses no source address to a loopback address arrives as 127.0.0.1, which is also the address of
//! the run's own reads and of its transaction generator. The flood therefore sends from addresses of
//! its own ([`super::flood_source`]): the node limits the flood, and the run is another client.
//!
//! The flood runs on a thread of its own so that the step loop goes on: the generator's traffic and
//! the checks fire while it runs. Every request goes through [`Sender`] and the time through
//! [`Clock`], so the tests drive the same code with counters and a clock that advances when told.
//!
//! BUILT, NOT RUN. Nothing starts without `ID_DEVNET_GO=yes`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use serde_json::{Value, json};

use super::api::{self, Http};
use super::checks::RoundSnapshot;
use super::driver::Clock;
use super::rules;
use super::run::{Res, ScenarioId};
use super::sentry;

/// The most client connections a wave holds open on one node.
pub const MAX_CLIENTS: u32 = 64;
/// The most requests a client sends in a second.
pub const MAX_RATE: u32 = 10;
/// The most next forgers a wave reaches over.
pub const MAX_AHEAD: u32 = 5;
/// The chain height below which the flood does not start: the block requests name heights up to
/// [`BLOCK_SPAN`] and each must exist.
pub const MIN_TIP: u32 = BLOCK_SPAN;
/// The block heights the requests of the mix name: 1 to this.
pub const BLOCK_SPAN: u32 = 50;

/// What the flood does: how many clients per loaded node, how fast, how far ahead the forgers are
/// chosen and for how many blocks it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloodPlan {
    /// The client connections per loaded node (threads, one request at a time each).
    pub clients: u32,
    /// The requests per second of each client.
    pub rate: u32,
    /// The next forgers a wave loads the hosts of.
    pub ahead: u32,
    /// How long the flood lasts, in blocks of 8 s (at most one round).
    pub blocks: u32,
}

impl FloodPlan {
    /// A plan inside the bounds: 1 to [`MAX_CLIENTS`] clients, 1 to [`MAX_RATE`] requests a second
    /// each, 1 to [`MAX_AHEAD`] forgers ahead, and at least one block.
    pub fn new(clients: u32, rate: u32, ahead: u32, blocks: u32) -> Res<FloodPlan> {
        if !(1..=MAX_CLIENTS).contains(&clients) {
            return Err(format!(
                "a flood has 1 to {MAX_CLIENTS} clients, not {clients}"
            ));
        }
        if !(1..=MAX_RATE).contains(&rate) {
            return Err(format!(
                "a flood client sends 1 to {MAX_RATE} requests a second, not {rate}"
            ));
        }
        if !(1..=MAX_AHEAD).contains(&ahead) {
            return Err(format!(
                "a flood loads the hosts of 1 to {MAX_AHEAD} next forgers, not {ahead}"
            ));
        }
        if blocks == 0 {
            return Err("a flood lasts at least one block".to_owned());
        }
        Ok(FloodPlan {
            clients,
            rate,
            ahead,
            blocks,
        })
    }

    /// The milliseconds between two requests of one client.
    pub fn interval_ms(&self) -> u64 {
        1_000 / u64::from(self.rate)
    }

    /// The requests per second one loaded node receives while the flood is on.
    pub fn per_node_rate(&self) -> u64 {
        u64::from(self.clients) * u64::from(self.rate)
    }
}

/// The routes the mix uses, in the order of its cycle.
pub const ROUTES: [&str; 7] = [
    "/network/status",
    "/block",
    "/validator/list",
    "/round/validators",
    "/mempool",
    "/asset",
    "/account/balance",
];

/// The `n`-th request of the mix: the route and its body, a complete valid request. `accounts` are
/// addresses that exist on the chain (the seated validators'); `n` fixes the choice, so a run's
/// requests repeat.
pub fn request(network: &str, n: u64, accounts: &[String]) -> (&'static str, String) {
    let route = match n % 8 {
        0 | 7 => ROUTES[0],
        1 => ROUTES[1],
        2 => ROUTES[2],
        3 => ROUTES[3],
        4 => ROUTES[4],
        5 => ROUTES[5],
        _ => ROUTES[6],
    };
    let fields = match route {
        "/block" => {
            let index = 1 + (n / 8) % u64::from(BLOCK_SPAN);
            json!({ "block_identifier": { "index": index } })
        }
        "/validator/list" => json!({ "offset": 0, "limit": 100 }),
        "/mempool" => json!({ "offset": 0, "limit": 20 }),
        "/asset" => json!({ "asset_id": "0".repeat(64) }),
        "/account/balance" if !accounts.is_empty() => {
            let at = usize::try_from((n / 8) % accounts.len() as u64).unwrap_or(0);
            json!({ "account_identifier": { "address": accounts[at] } })
        }
        // No account known: the status request again.
        "/account/balance" => return (ROUTES[0], api::request(network, json!({}))),
        _ => json!({}),
    };
    (route, api::request(network, fields))
}

/// Where the validators are and which nodes clients can reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// The node that hosts each validator account.
    pub hosts: BTreeMap<String, u32>,
    /// The nodes whose clients reach them only through other nodes: node -> its sentries.
    pub sentries: BTreeMap<u32, Vec<u32>>,
}

impl Layout {
    /// The layout of a run: the validators' hosts, and in the sentry layout the private relay
    /// reached through its two sentries.
    pub fn of(hosts: BTreeMap<String, u32>, sentry_layout: bool) -> Layout {
        let mut sentries = BTreeMap::new();
        if sentry_layout {
            sentries.insert(sentry::PRIVATE_NODE, sentry::SENTRY_NODES.to_vec());
        }
        Layout { hosts, sentries }
    }

    /// The nodes that host the validators scheduled for the `ahead` slots after `slot`, sorted
    /// and without repeats.
    pub fn next_hosts(&self, snapshot: &RoundSnapshot, slot: u64, ahead: u32) -> Vec<u32> {
        let mut out = BTreeSet::new();
        for step in 1..=u64::from(ahead) {
            if let Some(host) = snapshot
                .scheduled(slot + step)
                .and_then(|address| self.hosts.get(address))
            {
                out.insert(*host);
            }
        }
        out.into_iter().collect()
    }

    /// The nodes whose APIs receive the requests aimed at `hosts`: the host itself, or its
    /// sentries when its address is not one clients reach.
    pub fn loaded(&self, hosts: &[u32]) -> Vec<u32> {
        let mut out = BTreeSet::new();
        for host in hosts {
            match self.sentries.get(host) {
                Some(sentries) => out.extend(sentries.iter().copied()),
                None => {
                    out.insert(*host);
                }
            }
        }
        out.into_iter().collect()
    }
}

/// What one request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The node answered with this HTTP status.
    Status(u16),
    /// No answer: the connection failed, or the node did not reply in time.
    Failed,
}

/// How a request is sent.
pub trait Sender: Sync {
    /// `POST body` to `route` of node `node`.
    fn send(&self, node: u32, route: &str, body: &str) -> Answer;
}

/// The flood counts a 429 and does not wait for it: it sends through [`Http::post_once`], not
/// through the honest client's [`super::api::Api::post`].
impl Sender for Http {
    fn send(&self, node: u32, route: &str, body: &str) -> Answer {
        match self.post_once(node, route, body, None) {
            Ok(reply) => Answer::Status(reply.status),
            Err(_) => Answer::Failed,
        }
    }
}

/// What the requests to one node were answered with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// The requests sent.
    pub sent: u64,
    /// The answers with status 200.
    pub ok: u64,
    /// The answers with status 429 (the edge's limit on a client).
    pub rate_limited: u64,
    /// The answers with any other status.
    pub refused: u64,
    /// The requests with no answer.
    pub failed: u64,
    /// The time the answered requests took together, in milliseconds.
    pub total_ms: u64,
    /// The slowest answered request, in milliseconds.
    pub slowest_ms: u64,
}

impl NodeStats {
    fn add(&mut self, other: &NodeStats) {
        self.sent += other.sent;
        self.ok += other.ok;
        self.rate_limited += other.rate_limited;
        self.refused += other.refused;
        self.failed += other.failed;
        self.total_ms += other.total_ms;
        self.slowest_ms = self.slowest_ms.max(other.slowest_ms);
    }

    fn record(&mut self, answer: Answer, took_ms: u64) {
        self.sent += 1;
        match answer {
            Answer::Status(200) => self.ok += 1,
            Answer::Status(429) => self.rate_limited += 1,
            Answer::Status(_) => self.refused += 1,
            Answer::Failed => {
                self.failed += 1;
                return;
            }
        }
        self.total_ms += took_ms;
        self.slowest_ms = self.slowest_ms.max(took_ms);
    }

    fn to_json(&self) -> Value {
        json!({ "sent": self.sent, "ok": self.ok, "rateLimited": self.rate_limited, "refused": self.refused,
                "failed": self.failed, "totalMs": self.total_ms, "slowestMs": self.slowest_ms })
    }

    fn from_json(v: &Value) -> Res<NodeStats> {
        let n = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("a flood record has no {k}"))
        };
        Ok(NodeStats {
            sent: n("sent")?,
            ok: n("ok")?,
            rate_limited: n("rateLimited")?,
            refused: n("refused")?,
            failed: n("failed")?,
            total_ms: n("totalMs")?,
            slowest_ms: n("slowestMs")?,
        })
    }
}

/// One wave: a slot's span of the flood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave {
    /// The slot the wave began in.
    pub slot: u64,
    /// The start, in unix milliseconds.
    pub from_ms: i64,
    /// The end, in unix milliseconds.
    pub to_ms: i64,
    /// The nodes that host the next forgers.
    pub hosts: Vec<u32>,
    /// The nodes whose APIs were loaded.
    pub loaded: Vec<u32>,
    /// The requests of the wave that were answered with any status.
    pub answered: u64,
}

/// What a flood did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloodReport {
    /// The plan.
    pub plan: FloodPlan,
    /// Whether the run laid its devnet out with sentries.
    pub sentries: bool,
    /// The waves, in order.
    pub waves: Vec<Wave>,
    /// The requests per loaded node.
    pub stats: BTreeMap<u32, NodeStats>,
    /// The start, in unix milliseconds.
    pub started_ms: i64,
    /// The end, in unix milliseconds.
    pub ended_ms: i64,
    /// Whether the flood was stopped before its blocks were up.
    pub stopped_early: bool,
    /// The client threads that panicked: their requests are missing from the figures.
    pub panicked: u32,
}

impl FloodReport {
    /// The requests sent to all nodes.
    pub fn sent(&self) -> u64 {
        self.stats.values().map(|s| s.sent).sum()
    }

    /// The requests that were answered with any status.
    pub fn answered(&self) -> u64 {
        self.stats.values().map(|s| s.sent - s.failed).sum()
    }

    /// The report as a JSON value, for the results directory.
    pub fn to_json(&self) -> Value {
        let waves: Vec<Value> = self
            .waves
            .iter()
            .map(|w| json!({ "slot": w.slot, "from": w.from_ms, "to": w.to_ms, "hosts": w.hosts, "loaded": w.loaded, "answered": w.answered }))
            .collect();
        let stats: BTreeMap<String, Value> = self
            .stats
            .iter()
            .map(|(k, s)| (k.to_string(), s.to_json()))
            .collect();
        json!({
            "plan": { "clients": self.plan.clients, "rate": self.plan.rate, "ahead": self.plan.ahead, "blocks": self.plan.blocks },
            "sentries": self.sentries, "waves": waves, "stats": stats,
            "startedMs": self.started_ms, "endedMs": self.ended_ms, "stoppedEarly": self.stopped_early, "panicked": self.panicked,
        })
    }

    /// The report in `v`.
    pub fn from_json(v: &Value) -> Res<FloodReport> {
        let num = |v: &Value, k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("a flood record has no {k}"))
        };
        let small = |v: &Value, k: &str| -> Res<u32> {
            u32::try_from(num(v, k)?).map_err(|e| format!("{k}: {e}"))
        };
        let plan = v.get("plan").ok_or("a flood record has no plan")?;
        let plan = FloodPlan::new(
            small(plan, "clients")?,
            small(plan, "rate")?,
            small(plan, "ahead")?,
            small(plan, "blocks")?,
        )?;
        let nodes = |w: &Value, k: &str| -> Res<Vec<u32>> {
            w.get(k)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("a wave has no {k}"))?
                .iter()
                .map(|n| {
                    n.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| format!("a wave's {k} holds a non-number"))
                })
                .collect()
        };
        let mut waves = Vec::new();
        for w in v
            .get("waves")
            .and_then(Value::as_array)
            .ok_or("a flood record has no waves")?
        {
            waves.push(Wave {
                slot: num(w, "slot")?,
                from_ms: i64::try_from(num(w, "from")?).map_err(|e| e.to_string())?,
                to_ms: i64::try_from(num(w, "to")?).map_err(|e| e.to_string())?,
                hosts: nodes(w, "hosts")?,
                loaded: nodes(w, "loaded")?,
                answered: num(w, "answered")?,
            });
        }
        let mut stats = BTreeMap::new();
        for (k, s) in v
            .get("stats")
            .and_then(Value::as_object)
            .ok_or("a flood record has no stats")?
        {
            stats.insert(
                k.parse::<u32>().map_err(|e| format!("node {k}: {e}"))?,
                NodeStats::from_json(s)?,
            );
        }
        Ok(FloodReport {
            plan,
            sentries: v
                .get("sentries")
                .and_then(Value::as_bool)
                .ok_or("a flood record has no sentries")?,
            waves,
            stats,
            started_ms: i64::try_from(num(v, "startedMs")?).map_err(|e| e.to_string())?,
            ended_ms: i64::try_from(num(v, "endedMs")?).map_err(|e| e.to_string())?,
            stopped_early: v
                .get("stoppedEarly")
                .and_then(Value::as_bool)
                .ok_or("a flood record has no stoppedEarly")?,
            panicked: small(v, "panicked")?,
        })
    }
}

/// What a flood is started with.
#[derive(Debug, Clone)]
pub struct Job {
    /// The plan.
    pub plan: FloodPlan,
    /// The network's name in the API's network identifier.
    pub network: String,
    /// The network epoch, in unix milliseconds.
    pub epoch_ms: i64,
    /// The seated validators of the round the flood is in.
    pub snapshot: RoundSnapshot,
    /// The hosts and the sentries.
    pub layout: Layout,
    /// Addresses that exist on the chain, for the balance requests.
    pub accounts: Vec<String>,
}

/// The slot of the instant `now_ms`, from the network epoch.
pub fn slot_at(epoch_ms: i64, now_ms: i64) -> u64 {
    u64::try_from((now_ms - epoch_ms).max(0)).unwrap_or(0) / (rules::BLOCK_TIME * 1_000)
}

/// The instant at which slot `slot` begins.
pub fn slot_start_ms(epoch_ms: i64, slot: u64) -> i64 {
    epoch_ms + i64::try_from(slot * rules::BLOCK_TIME * 1_000).unwrap_or(i64::MAX / 2)
}

/// The longest a wait goes without looking at the stop flag.
const NAP_SLICE_MS: u64 = 250;

/// Wait `ms`, in slices, giving up at once when `stop` is set.
fn nap<C: Clock>(clock: &C, ms: u64, stop: &AtomicBool) {
    let mut left = ms;
    while left > 0 && !stop.load(Ordering::Relaxed) {
        let slice = left.min(NAP_SLICE_MS);
        clock.sleep_ms(slice);
        left -= slice;
    }
}

/// Which client of which node a wave's thread is.
#[derive(Debug, Clone, Copy)]
struct Client {
    /// The node it asks.
    node: u32,
    /// The number of its first request in the mix.
    first: u64,
    /// The milliseconds after the wave began at which it sends its first request.
    phase: i64,
}

/// One client's requests to `node` in one wave: one every `interval`, from `phase` after the wave
/// began (the clients of a node are spread over the interval, so a node sees a steady stream and
/// not a volley), until `wave_end`. A request that takes longer than the interval does not make the
/// client send the ones it missed back to back: the ticks that passed are dropped, as a real client
/// that waits for its answer would drop them.
fn client_wave<S: Sender, C: Clock>(
    sender: &S,
    clock: &C,
    job: &Job,
    client: Client,
    wave_end: i64,
    stop: &AtomicBool,
) -> NodeStats {
    let Client { node, first, phase } = client;
    let mut stats = NodeStats::default();
    let interval = i64::try_from(job.plan.interval_ms())
        .unwrap_or(1_000)
        .max(1);
    let start = clock.now_ms() + phase;
    let mut k = 0i64;
    while !stop.load(Ordering::Relaxed) {
        let due = start + k * interval;
        if due >= wave_end {
            break;
        }
        let now = clock.now_ms();
        if due > now {
            nap(clock, u64::try_from(due - now).unwrap_or(0), stop);
            if stop.load(Ordering::Relaxed) {
                break;
            }
        }
        let (route, body) = request(
            &job.network,
            first + u64::try_from(k).unwrap_or(0),
            &job.accounts,
        );
        let sent_at = clock.now_ms();
        let answer = sender.send(node, route, &body);
        let done = clock.now_ms();
        stats.record(answer, u64::try_from(done - sent_at).unwrap_or(0));
        k += 1;
        if start + k * interval < done {
            // The ticks that passed while the request was out are not made up.
            k = (done - start + interval - 1) / interval;
        }
    }
    stats
}

/// Run the flood to the end of its blocks, or until `stop` is set.
pub fn run<S: Sender, C: Clock + Sync>(
    sender: &S,
    clock: &C,
    job: &Job,
    stop: &AtomicBool,
    sentries: bool,
) -> FloodReport {
    let started = clock.now_ms();
    let end = started
        + i64::try_from(u64::from(job.plan.blocks) * rules::BLOCK_TIME * 1_000).unwrap_or(0);
    let mut report = FloodReport {
        plan: job.plan,
        sentries,
        waves: Vec::new(),
        stats: BTreeMap::new(),
        started_ms: started,
        ended_ms: started,
        stopped_early: false,
        panicked: 0,
    };
    while !stop.load(Ordering::Relaxed) && clock.now_ms() < end {
        let now = clock.now_ms();
        let slot = slot_at(job.epoch_ms, now);
        let wave_end = slot_start_ms(job.epoch_ms, slot + 1).min(end);
        let hosts = job.layout.next_hosts(&job.snapshot, slot, job.plan.ahead);
        let loaded = job.layout.loaded(&hosts);
        let (wave_stats, panicked): (Vec<(u32, NodeStats)>, u32) = std::thread::scope(|scope| {
            let handles: Vec<_> = loaded
                .iter()
                .flat_map(|&node| (0..job.plan.clients).map(move |c| (node, c)))
                .map(|(node, client)| {
                    let first = (slot % 1_000) * 100_003 + u64::from(client) * 37;
                    let phase = i64::try_from(
                        job.plan.interval_ms() * u64::from(client) / u64::from(job.plan.clients),
                    )
                    .unwrap_or(0);
                    scope.spawn(move || {
                        (
                            node,
                            client_wave(
                                sender,
                                clock,
                                job,
                                Client { node, first, phase },
                                wave_end,
                                stop,
                            ),
                        )
                    })
                })
                .collect();
            let mut done = Vec::new();
            let mut panicked = 0u32;
            for handle in handles {
                match handle.join() {
                    Ok(one) => done.push(one),
                    Err(_) => panicked += 1,
                }
            }
            (done, panicked)
        });
        report.panicked += panicked;
        let mut answered = 0u64;
        for (node, stats) in &wave_stats {
            answered += stats.sent - stats.failed;
            report.stats.entry(*node).or_default().add(stats);
        }
        let left = wave_end - clock.now_ms();
        // A wave the stop cut short ends where it was cut, not where its slot would have.
        let to_ms = if stop.load(Ordering::Relaxed) {
            clock.now_ms().min(wave_end)
        } else {
            wave_end
        };
        report.waves.push(Wave {
            slot,
            from_ms: now,
            to_ms,
            hosts,
            loaded,
            answered,
        });
        // A wave with nobody to load, or one that ended early, waits out its slot.
        if left > 0 {
            nap(clock, u64::try_from(left).unwrap_or(0), stop);
        }
    }
    report.ended_ms = clock.now_ms();
    report.stopped_early = report.ended_ms < end;
    report
}

/// A flood on its own thread.
pub struct Running {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<FloodReport>>,
    /// The scenario whose step started it.
    pub scenario: ScenarioId,
    /// The step that started it.
    pub step: String,
}

impl Running {
    /// Start `job` on a thread. The sender and the clock move onto it.
    pub fn start<S, C>(
        sender: S,
        clock: C,
        job: Job,
        sentries: bool,
        scenario: ScenarioId,
        step: &str,
    ) -> Running
    where
        S: Sender + Send + 'static,
        C: Clock + Send + Sync + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || run(&sender, &clock, &job, &flag, sentries));
        Running {
            stop,
            handle: Some(handle),
            scenario,
            step: step.to_owned(),
        }
    }

    /// Whether the flood has used up its blocks.
    pub fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Stop the flood (if it is still on) and take its report.
    pub fn stop(mut self) -> Res<FloodReport> {
        self.stop.store(true, Ordering::Relaxed);
        self.handle
            .take()
            .ok_or_else(|| "the flood was already taken".to_owned())?
            .join()
            .map_err(|_| "the flood thread panicked".to_owned())
    }
}

impl Drop for Running {
    /// A flood that is dropped, because the run ended on an error, stops sending.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The requests the flood started by `step` of `scenario` sent and the number that were answered,
/// for a check.
pub fn delivered_by(
    reports: &[FloodEntry],
    scenario: ScenarioId,
    step: &str,
) -> Option<(u64, u64)> {
    reports
        .iter()
        .find(|e| e.scenario == scenario && e.step == step)
        .map(|e| (e.report.sent(), e.report.answered()))
}

/// A flood's report with the step that started it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloodEntry {
    /// The scenario.
    pub scenario: ScenarioId,
    /// The step that started the flood.
    pub step: String,
    /// What it did.
    pub report: FloodReport,
}

/// The file of the results directory that holds the flood reports.
pub const REPORT_FILE: &str = "flood.json";

/// Write the reports to `dir/flood.json`.
pub fn write_reports(dir: &std::path::Path, entries: &[FloodEntry]) -> Res<()> {
    let list: Vec<Value> = entries
        .iter()
        .map(|e| json!({ "scenario": e.scenario.label(), "step": e.step, "report": e.report.to_json() }))
        .collect();
    let path = dir.join(REPORT_FILE);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&list).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("{}: {e}", path.display()))
}

/// The reports in `dir/flood.json`; none when the file is absent.
pub fn read_reports(dir: &std::path::Path) -> Res<Vec<FloodEntry>> {
    let path = dir.join(REPORT_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let list: Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    list.as_array()
        .ok_or_else(|| format!("{} is not a list", path.display()))?
        .iter()
        .map(|e| {
            Ok(FloodEntry {
                scenario: ScenarioId::parse(
                    e.get("scenario")
                        .and_then(Value::as_str)
                        .ok_or("a flood entry has no scenario")?,
                )?,
                step: e
                    .get("step")
                    .and_then(Value::as_str)
                    .ok_or("a flood entry has no step")?
                    .to_owned(),
                report: FloodReport::from_json(
                    e.get("report").ok_or("a flood entry has no report")?,
                )?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicI64;

    /// A clock that moves only when the thread that made it waits: the clients' waits (on other
    /// threads) take no time, so a wave sends exactly the requests its rate and length give.
    struct Ticking(AtomicI64, std::thread::ThreadId);

    impl Ticking {
        fn at(ms: i64) -> Ticking {
            Ticking(AtomicI64::new(ms), std::thread::current().id())
        }
    }

    impl Clock for Ticking {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
        fn sleep_ms(&self, ms: u64) {
            if std::thread::current().id() == self.1 {
                self.0
                    .fetch_add(i64::try_from(ms).unwrap_or(0), Ordering::SeqCst);
            }
        }
    }

    /// A sender that answers 200 and keeps what it was asked.
    #[derive(Default)]
    struct Counting {
        seen: Mutex<Vec<(u32, String, String)>>,
        status: Option<u16>,
    }

    impl Sender for Counting {
        fn send(&self, node: u32, route: &str, body: &str) -> Answer {
            self.seen
                .lock()
                .unwrap()
                .push((node, route.to_owned(), body.to_owned()));
            self.status.map_or(Answer::Failed, Answer::Status)
        }
    }

    fn snapshot() -> RoundSnapshot {
        RoundSnapshot {
            round: 2,
            seated: (0..53).map(|i| format!("v{i}")).collect(),
            positions: (0..53).collect(),
        }
    }

    /// Validator `i` is hosted by node `1 + i % 5`.
    fn layout(sentries: bool) -> Layout {
        Layout::of(
            (0..53).map(|i| (format!("v{i}"), 1 + i % 5)).collect(),
            sentries,
        )
    }

    fn job(layout: Layout, plan: FloodPlan) -> Job {
        Job {
            plan,
            network: "devnet".into(),
            epoch_ms: 1_000_000,
            snapshot: snapshot(),
            layout,
            accounts: (0..4).map(|i| format!("addr{i}")).collect(),
        }
    }

    #[test]
    fn a_plan_outside_its_bounds_is_refused_and_one_inside_gives_its_rates() {
        assert!(FloodPlan::new(0, 4, 3, 53).is_err());
        assert!(FloodPlan::new(65, 4, 3, 53).is_err());
        assert!(FloodPlan::new(32, 0, 3, 53).is_err());
        assert!(FloodPlan::new(32, 11, 3, 53).is_err());
        assert!(FloodPlan::new(32, 4, 0, 53).is_err());
        assert!(FloodPlan::new(32, 4, 6, 53).is_err());
        assert!(FloodPlan::new(32, 4, 3, 0).is_err());
        let plan = FloodPlan::new(32, 4, 3, 53).unwrap();
        assert_eq!((plan.interval_ms(), plan.per_node_rate()), (250, 128));
    }

    #[test]
    fn every_request_of_the_mix_is_a_complete_request_for_a_route_of_the_api() {
        let accounts = vec!["tice1a".to_owned(), "tice1b".to_owned()];
        let mut routes = BTreeSet::new();
        for n in 0..400 {
            let (route, body) = request("devnet", n, &accounts);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["network_identifier"]["blockchain"], "iceroot");
            assert_eq!(v["network_identifier"]["network"], "devnet");
            assert!(ROUTES.contains(&route), "{route}");
            match route {
                "/block" => {
                    let i = v["block_identifier"]["index"].as_u64().unwrap();
                    assert!((1..=u64::from(BLOCK_SPAN)).contains(&i), "{i}");
                }
                "/account/balance" => {
                    let a = v["account_identifier"]["address"].as_str().unwrap();
                    assert!(accounts.iter().any(|x| x == a));
                }
                "/validator/list" => assert_eq!(v["limit"], 100),
                _ => {}
            }
            routes.insert(route);
        }
        assert_eq!(routes.len(), ROUTES.len(), "every route is used");
        // With no account known the balance request becomes a status request.
        let (route, _) = request("devnet", 6, &[]);
        assert_eq!(route, "/network/status");
        // The requests repeat for the same number.
        assert_eq!(
            request("devnet", 9, &accounts),
            request("devnet", 9, &accounts)
        );
    }

    #[test]
    fn no_request_of_the_mix_is_larger_than_a_small_body() {
        for n in 0..64 {
            let (_, body) = request("devnet", n, &["tice1xyz".to_owned()]);
            assert!(body.len() < 256, "{} bytes", body.len());
        }
    }

    #[test]
    fn the_next_forgers_hosts_are_those_of_the_validators_scheduled_after_the_slot() {
        let (snapshot, layout) = (snapshot(), layout(false));
        let order = rules::forging_order(2, 53);
        let host = |slot: u64| 1 + order[(slot % 53) as usize] as u32 % 5;
        for slot in [0u64, 7, 52, 100] {
            let expected: BTreeSet<u32> = (1..=3).map(|k| host(slot + k)).collect();
            assert_eq!(
                layout.next_hosts(&snapshot, slot, 3),
                expected.into_iter().collect::<Vec<_>>(),
                "slot {slot}"
            );
        }
        assert!(layout.next_hosts(&snapshot, 5, 1).len() == 1);
    }

    #[test]
    fn in_the_sentry_layout_the_private_nodes_clients_reach_its_sentries() {
        let open = layout(false);
        let strict = layout(true);
        assert_eq!(open.loaded(&[2, 5]), vec![2, 5]);
        assert_eq!(strict.loaded(&[2, 5]), vec![2, 6, 7]);
        assert_eq!(strict.loaded(&[5]), vec![6, 7]);
        assert_eq!(strict.loaded(&[1, 3]), vec![1, 3]);
        assert!(strict.loaded(&[]).is_empty());
    }

    #[test]
    fn a_flood_sends_the_planned_rate_to_the_nodes_of_the_next_forgers_only() {
        let plan = FloodPlan::new(3, 2, 2, 2).unwrap();
        let job = job(layout(false), plan);
        // The flood begins on a slot boundary; 2 blocks are two waves of 8 s.
        let clock = Ticking::at(job.epoch_ms + 40 * 8_000);
        let sender = Counting {
            status: Some(200),
            ..Counting::default()
        };
        let report = run(&sender, &clock, &job, &AtomicBool::new(false), false);
        assert_eq!(report.waves.len(), 2, "two slots of 8 s");
        assert!(!report.stopped_early);
        let seen = sender.seen.lock().unwrap();
        // Per wave: each loaded node gets clients x rate x 8 s = 3 x 2 x 8 requests.
        for wave in &report.waves {
            assert!(!wave.loaded.is_empty());
            assert_eq!(wave.loaded, wave.hosts, "no sentries in this layout");
        }
        let expected: u64 = report
            .waves
            .iter()
            .map(|w| w.loaded.len() as u64 * 3 * 16)
            .sum();
        assert_eq!(report.sent(), expected);
        assert_eq!(seen.len() as u64, expected);
        assert_eq!(report.answered(), expected);
        assert_eq!(report.stats.values().map(|s| s.ok).sum::<u64>(), expected);
        // Only the nodes of the waves' hosts were asked.
        let allowed: BTreeSet<u32> = report.waves.iter().flat_map(|w| w.loaded.clone()).collect();
        assert!(seen.iter().all(|(n, _, _)| allowed.contains(n)));
        // Every request was one of the mix.
        assert!(seen.iter().all(|(_, r, _)| ROUTES.contains(&r.as_str())));
    }

    #[test]
    fn a_flood_aimed_at_the_private_node_loads_its_sentries_and_never_the_node() {
        let plan = FloodPlan::new(2, 1, 5, 14).unwrap();
        let job = job(layout(true), plan);
        let clock = Ticking::at(job.epoch_ms);
        let sender = Counting {
            status: Some(200),
            ..Counting::default()
        };
        let report = run(&sender, &clock, &job, &AtomicBool::new(false), true);
        assert!(report.sentries);
        assert!(
            report.waves.iter().any(|w| w.hosts.contains(&5)),
            "node 5 hosts the forger of slot 12, which the waves of slots 7 to 11 look ahead to"
        );
        let seen = sender.seen.lock().unwrap();
        assert!(
            seen.iter().all(|(n, _, _)| *n != 5),
            "node 5 is not reached"
        );
        assert!(seen.iter().any(|(n, _, _)| *n == 6 || *n == 7));
        for wave in &report.waves {
            if wave.hosts.contains(&5) {
                assert!(wave.loaded.contains(&6) && wave.loaded.contains(&7));
            }
        }
    }

    #[test]
    fn answers_are_counted_by_status_and_a_node_that_does_not_answer_counts_as_failed() {
        let plan = FloodPlan::new(1, 1, 1, 1).unwrap();
        let job = job(layout(false), plan);
        for (status, field) in [
            (Some(200u16), "ok"),
            (Some(429), "rate"),
            (Some(503), "refused"),
            (None, "failed"),
        ] {
            let clock = Ticking::at(job.epoch_ms + 8_000);
            let sender = Counting {
                status,
                ..Counting::default()
            };
            let report = run(&sender, &clock, &job, &AtomicBool::new(false), false);
            let total: u64 = report.stats.values().map(|s| s.sent).sum();
            assert_eq!(total, 8, "one request a second for 8 s to one node");
            let got = |f: fn(&NodeStats) -> u64| report.stats.values().map(f).sum::<u64>();
            let (ok, limited, refused, failed) = (
                got(|s| s.ok),
                got(|s| s.rate_limited),
                got(|s| s.refused),
                got(|s| s.failed),
            );
            let (a, b, c, d) = match field {
                "ok" => (8, 0, 0, 0),
                "rate" => (0, 8, 0, 0),
                "refused" => (0, 0, 8, 0),
                _ => (0, 0, 0, 8),
            };
            assert_eq!((ok, limited, refused, failed), (a, b, c, d), "{field}");
            assert_eq!(report.answered(), 8 - failed);
        }
    }

    /// A sender that takes `took` milliseconds of a shared clock for each request.
    struct Slow<'a>(&'a AtomicI64, i64);

    impl Sender for Slow<'_> {
        fn send(&self, _: u32, _: &str, _: &str) -> Answer {
            self.0.fetch_add(self.1, Ordering::SeqCst);
            Answer::Status(200)
        }
    }

    /// A clock over a shared counter that a slow sender moves.
    struct Shared<'a>(&'a AtomicI64);

    impl Clock for Shared<'_> {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
        fn sleep_ms(&self, ms: u64) {
            self.0
                .fetch_add(i64::try_from(ms).unwrap_or(0), Ordering::SeqCst);
        }
    }

    #[test]
    fn a_client_whose_requests_are_slow_drops_the_ticks_that_passed_instead_of_bursting() {
        // Two requests a second: ticks 500 ms apart; each request takes 2 s.
        let plan = FloodPlan::new(1, 2, 1, 1).unwrap();
        let job = job(layout(false), plan);
        let now = AtomicI64::new(0);
        let stats = client_wave(
            &Slow(&now, 2_000),
            &Shared(&now),
            &job,
            Client {
                node: 1,
                first: 0,
                phase: 0,
            },
            8_000,
            &AtomicBool::new(false),
        );
        // Sent at 0, 2000, 4000 and 6000: the ticks at 500, 1000 and 1500 are not made up.
        assert_eq!(stats.sent, 4);
        // A fast sender keeps the rate: 16 requests in 8 s.
        let now = AtomicI64::new(0);
        let stats = client_wave(
            &Slow(&now, 0),
            &Shared(&now),
            &job,
            Client {
                node: 1,
                first: 0,
                phase: 0,
            },
            8_000,
            &AtomicBool::new(false),
        );
        assert_eq!(stats.sent, 16);
    }

    #[test]
    fn the_clients_of_a_node_start_spread_over_the_interval() {
        // Four clients at 2 a second: the interval is 500 ms and the phases are 0, 125, 250, 375.
        let plan = FloodPlan::new(4, 2, 1, 1).unwrap();
        let job = job(layout(false), plan);
        let first_times = |client: i64| {
            let now = AtomicI64::new(0);
            let seen = Mutex::new(Vec::new());
            struct Note<'a>(&'a AtomicI64, &'a Mutex<Vec<i64>>);
            impl Sender for Note<'_> {
                fn send(&self, _: u32, _: &str, _: &str) -> Answer {
                    self.1.lock().unwrap().push(self.0.load(Ordering::SeqCst));
                    Answer::Status(200)
                }
            }
            client_wave(
                &Note(&now, &seen),
                &Shared(&now),
                &job,
                Client {
                    node: 1,
                    first: 0,
                    phase: client * 125,
                },
                1_000,
                &AtomicBool::new(false),
            );
            seen.into_inner().unwrap()
        };
        assert_eq!(first_times(0), vec![0, 500]);
        assert_eq!(first_times(1), vec![125, 625]);
        assert_eq!(first_times(3), vec![375, 875]);
    }

    #[test]
    fn a_dropped_flood_stops_sending() {
        struct Quiet;
        impl Sender for Quiet {
            fn send(&self, _: u32, _: &str, _: &str) -> Answer {
                Answer::Status(200)
            }
        }
        let plan = FloodPlan::new(1, 1, 1, 50).unwrap();
        let mut j = job(layout(false), plan);
        j.epoch_ms = super::super::driver::SystemClock.now_ms();
        let running = Running::start(
            Quiet,
            super::super::driver::SystemClock,
            j,
            false,
            ScenarioId(17),
            "flood-on",
        );
        let flag = Arc::clone(&running.stop);
        drop(running);
        assert!(flag.load(Ordering::Relaxed));
    }

    #[test]
    fn a_wave_counts_its_answered_requests_and_a_client_that_panics_is_counted() {
        let plan = FloodPlan::new(2, 1, 1, 1).unwrap();
        let job = job(layout(false), plan);
        let clock = Ticking::at(job.epoch_ms + 8_000);
        let sender = Counting {
            status: Some(200),
            ..Counting::default()
        };
        let report = run(&sender, &clock, &job, &AtomicBool::new(false), false);
        assert_eq!(report.waves.len(), 1);
        assert_eq!(report.waves[0].answered, report.sent());
        assert_eq!(report.panicked, 0);
        // No answers: the wave is there, and nothing in it was answered.
        let silent = Counting::default();
        let clock = Ticking::at(job.epoch_ms + 8_000);
        let report = run(&silent, &clock, &job, &AtomicBool::new(false), false);
        assert_eq!((report.waves[0].answered, report.answered()), (0, 0));
        assert!(report.sent() > 0);
        // A sender that panics: the clients' threads end, and the report says how many.
        struct Boom;
        impl Sender for Boom {
            fn send(&self, _: u32, _: &str, _: &str) -> Answer {
                panic!("a sender that fails")
            }
        }
        let clock = Ticking::at(job.epoch_ms + 8_000);
        let report = run(&Boom, &clock, &job, &AtomicBool::new(false), false);
        assert_eq!(report.panicked, 2, "two clients on one loaded node");
        assert_eq!(report.sent(), 0);
    }

    #[test]
    fn a_wave_cut_short_by_the_stop_ends_where_it_was_cut() {
        struct StopAfterOne<'a>(&'a AtomicBool);
        impl Sender for StopAfterOne<'_> {
            fn send(&self, _: u32, _: &str, _: &str) -> Answer {
                self.0.store(true, Ordering::Relaxed);
                Answer::Status(200)
            }
        }
        let plan = FloodPlan::new(1, 1, 1, 3).unwrap();
        let job = job(layout(false), plan);
        let stop = AtomicBool::new(false);
        let clock = Ticking::at(job.epoch_ms + 8_000);
        let report = run(&StopAfterOne(&stop), &clock, &job, &stop, false);
        assert_eq!(report.waves.len(), 1);
        assert!(report.stopped_early);
        assert!(
            report.waves[0].to_ms <= report.waves[0].from_ms + 8_000,
            "the wave does not claim the rest of its slot"
        );
        assert_eq!(
            report.waves[0].to_ms, report.waves[0].from_ms,
            "the clock had not moved"
        );
    }

    #[test]
    fn a_flood_stopped_at_once_sends_nothing_and_says_it_stopped_early() {
        let plan = FloodPlan::new(2, 2, 2, 5).unwrap();
        let job = job(layout(false), plan);
        let clock = Ticking::at(job.epoch_ms);
        let sender = Counting::default();
        let report = run(&sender, &clock, &job, &AtomicBool::new(true), false);
        assert_eq!((report.sent(), report.waves.len()), (0, 0));
        assert!(report.stopped_early);
    }

    #[test]
    fn a_running_flood_is_stopped_by_its_handle_and_its_report_comes_back() {
        // A real clock and a sender that answers at once; the flood is cut after a moment.
        struct Quiet;
        impl Sender for Quiet {
            fn send(&self, _: u32, _: &str, _: &str) -> Answer {
                Answer::Status(200)
            }
        }
        let plan = FloodPlan::new(1, 1, 1, 50).unwrap();
        let mut j = job(layout(false), plan);
        j.epoch_ms = super::super::driver::SystemClock.now_ms();
        let running = Running::start(
            Quiet,
            super::super::driver::SystemClock,
            j,
            false,
            ScenarioId(17),
            "flood-on",
        );
        assert!(!running.finished());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let report = running.stop().unwrap();
        assert!(report.stopped_early);
        assert!(report.ended_ms - report.started_ms < 5_000);
    }

    #[test]
    fn the_report_is_written_and_read_back_equal() {
        let plan = FloodPlan::new(2, 2, 2, 2).unwrap();
        let job = job(layout(true), plan);
        let clock = Ticking::at(job.epoch_ms);
        let sender = Counting {
            status: Some(200),
            ..Counting::default()
        };
        let report = run(&sender, &clock, &job, &AtomicBool::new(false), true);
        assert_eq!(FloodReport::from_json(&report.to_json()).unwrap(), report);
        let dir = std::env::temp_dir().join(format!("flood-report-{}", std::process::id()));
        let entries = vec![FloodEntry {
            scenario: ScenarioId(17),
            step: "flood-on".into(),
            report: report.clone(),
        }];
        write_reports(&dir, &entries).unwrap();
        assert_eq!(read_reports(&dir).unwrap(), entries);
        assert_eq!(
            delivered_by(&entries, ScenarioId(17), "flood-on"),
            Some((report.sent(), report.answered()))
        );
        assert_eq!(delivered_by(&entries, ScenarioId(17), "other"), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            read_reports(&dir).unwrap().is_empty(),
            "no file, no reports"
        );
    }

    #[test]
    fn the_slot_of_an_instant_follows_the_epoch() {
        assert_eq!(slot_at(1_000, 500), 0, "before the epoch is slot 0");
        assert_eq!(slot_at(1_000, 1_000 + 7_999), 0);
        assert_eq!(slot_at(1_000, 1_000 + 8_000), 1);
        assert_eq!(slot_start_ms(1_000, 3), 1_000 + 24_000);
    }
}
