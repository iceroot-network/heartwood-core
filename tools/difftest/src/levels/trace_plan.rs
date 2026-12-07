//! `ac-twin` and `ac-l2h-900`: the headless twins of the pause and fork drills and the chains at the
//! public networks' 900-block lock, as plans (`scenarios/lockstep/*.json`, format
//! `heartwood-ac-twin/1`) run at the state level.
//!
//! **What a plan holds.** A plan names the chain its contexts come from and the transactions of the
//! asset layer that meet those contexts:
//!
//! ```text
//! { "format": "heartwood-ac-twin/1", "id": "AC3-PAUSE-TWIN", "kind": "pause" | "bound900" | "fork",
//!   "title": "...", "chain": { a scenario of format heartwood-fin-scenario/2 },     (pause, bound900)
//!   "minLockBlocks": 10, "accounts": ["a1", ...],
//!   "steps": [ { "at": { "height": 4 } | { "paused": "first" } | { "paused": "last" }
//!                       | { "free": "afterPause" } | { "last": true },       (chain contexts)
//!                "do": "lock" | "claim" | "refund" | "transfer" | "time_lock" | "time_claim",
//!                ..., "expect": "ok" | "<refusal code>", "final": true | false } ] }
//! ```
//!
//! A `fork` plan has no chain: its steps carry the context (`"ctx": {"height", "finalized",
//! "paused"}`) and come in lists `common`, `loser` and `winner`.
//!
//! **The chain** of a `pause` or `bound900` plan is built by the headless producer of the finality
//! release (`lockstep::fin_scenario`: the forgers named in `down` are stopped for stretches of
//! slots, the chain is judged against the finality reference, reverted and replayed), so the stall
//! rule, the finalized heights and the pause are the production state machine's own. From it the
//! twin reads, block by block, the height, the slot, the finalized height of the parent and the
//! pause flag, and applies the plan's transactions to a ledger of its own under those contexts by
//! the production rules (`Rig`): the hash-lock handlers, the time-lock handlers and the pause
//! filter judge them. The asset transactions are not carried by the chain's blocks: that needs the
//! producer to take transactions of the asset layer, which the asset mix of the lockstep producer
//! brings (the token `lockstep-assets`).
//!
//! **The fork** twin builds two branches from one fork point at the state level: the losing
//! branch's blocks are applied under their own scope, taken back with the production undo (the
//! state must equal the fork point's), and the winning branch is applied from there and then again
//! from a copy of the fork point (the two states must be equal: reorg equality).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};

use crate::lockstep::fin_scenario::{FinScenario, engines_of, run_scenario};
use crate::lockstep::slots::SlotRun;
use crate::subjects::escrow_trace::{Ctx, ONE_ROOT, Rig, Sent};
use heartwood_crypto::assets::EscrowId;

/// The format string of a plan.
pub const FORMAT: &str = "heartwood-ac-twin/1";

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// The block of this height.
    Height(u32),
    /// The first paused block.
    FirstPaused,
    /// The last paused block.
    LastPaused,
    /// The first block after the last paused one.
    AfterPause,
    /// The last block of the chain.
    Last,
    /// A context the plan states.
    Explicit(Ctx),
}

/// A number written relative to the step's own block or absolute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rel {
    /// This height.
    Height(u32),
    /// The block's height (or slot) plus this.
    Plus(u32),
}

impl Rel {
    fn of(value: &Value, what: &str) -> Result<Rel, String> {
        let number = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
        };
        match (number("height"), number("plus")) {
            (Some(n), None) => Ok(Rel::Height(n)),
            (None, Some(n)) => Ok(Rel::Plus(n)),
            _ => Err(format!("{what} is {{\"height\": n}} or {{\"plus\": n}}")),
        }
    }

    fn at(self, base: u32) -> u32 {
        match self {
            Rel::Height(n) => n,
            Rel::Plus(n) => base.saturating_add(n),
        }
    }
}

/// What a step does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// A hash lock of ROOT.
    Lock {
        /// The sender.
        sender: String,
        /// The recipient.
        recipient: String,
        /// Whole ROOT.
        amount: u64,
        /// The name of the secret.
        secret: String,
        /// The expiry height.
        expiry: Rel,
    },
    /// A claim of a named lock.
    Claim {
        /// The submitter.
        who: String,
        /// The lock's name.
        lock: String,
        /// The secret's name, or `wrong`.
        secret: String,
    },
    /// A refund of a named lock.
    Refund {
        /// The submitter.
        who: String,
        /// The lock's name.
        lock: String,
    },
    /// A ROOT transfer.
    Transfer {
        /// The sender.
        who: String,
        /// The recipient.
        to: String,
        /// Whole ROOT.
        amount: u64,
    },
    /// A time-locked transfer of ROOT.
    TimeLock {
        /// The sender.
        who: String,
        /// The recipient.
        to: String,
        /// Whole ROOT.
        amount: u64,
        /// The unlock slot.
        unlock: Rel,
    },
    /// A claim of a named time-locked entry.
    TimeClaim {
        /// The submitter.
        who: String,
        /// The entry's name.
        entry: String,
    },
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The block it stands at.
    pub at: At,
    /// What it does.
    pub op: Op,
    /// The name it gives the lock or the entry it makes.
    pub name: Option<String>,
    /// `ok`, or the refusal code the production rules must answer.
    pub expect: String,
    /// Whether the block of an accepted claim or refund must be final at the end of the chain.
    pub finality: Option<bool>,
}

fn text<'a>(object: &'a Value, key: &str) -> Result<&'a str, String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("a step has no {key}"))
}

fn own(object: &Value, key: &str) -> Result<String, String> {
    text(object, key).map(str::to_owned)
}

fn whole(object: &Value, key: &str) -> Result<u64, String> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("a step has no whole number {key}"))
}

impl Step {
    /// A step from its JSON.
    pub fn parse(value: &Value) -> Result<Step, String> {
        let at = if let Some(ctx) = value.get("ctx") {
            let number = |key: &str| {
                ctx.get(key)
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| format!("a context has no {key}"))
            };
            let height = number("height")?;
            At::Explicit(Ctx {
                height,
                slot: number("slot").unwrap_or(height),
                finalized: number("finalized")?,
                paused: ctx.get("paused").and_then(Value::as_bool).unwrap_or(false),
            })
        } else {
            let at = value.get("at").ok_or("a step has no at")?;
            if let Some(height) = at.get("height").and_then(Value::as_u64) {
                At::Height(u32::try_from(height).map_err(|_| "a height")?)
            } else if let Some(which) = at.get("paused").and_then(Value::as_str) {
                match which {
                    "first" => At::FirstPaused,
                    "last" => At::LastPaused,
                    other => return Err(format!("paused is first or last, not {other:?}")),
                }
            } else if at.get("free").and_then(Value::as_str) == Some("afterPause") {
                At::AfterPause
            } else if at.get("last").and_then(Value::as_bool) == Some(true) {
                At::Last
            } else {
                return Err("at is a height, a pause position or the last block".to_owned());
            }
        };
        let op = match text(value, "do")? {
            "lock" => Op::Lock {
                sender: own(value, "sender")?,
                recipient: own(value, "recipient")?,
                amount: whole(value, "amount")?,
                secret: own(value, "secret")?,
                expiry: Rel::of(value.get("expiry").ok_or("a lock has no expiry")?, "expiry")?,
            },
            "claim" => Op::Claim {
                who: own(value, "who")?,
                lock: own(value, "lock")?,
                secret: own(value, "secret")?,
            },
            "refund" => Op::Refund {
                who: own(value, "who")?,
                lock: own(value, "lock")?,
            },
            "transfer" => Op::Transfer {
                who: own(value, "who")?,
                to: own(value, "to")?,
                amount: whole(value, "amount")?,
            },
            "time_lock" => Op::TimeLock {
                who: own(value, "who")?,
                to: own(value, "to")?,
                amount: whole(value, "amount")?,
                unlock: Rel::of(
                    value.get("unlock").ok_or("a time lock has no unlock")?,
                    "unlock",
                )?,
            },
            "time_claim" => Op::TimeClaim {
                who: own(value, "who")?,
                entry: own(value, "entry")?,
            },
            other => return Err(format!("{other:?} is no operation of a plan")),
        };
        Ok(Step {
            at,
            op,
            name: value.get("name").and_then(Value::as_str).map(str::to_owned),
            expect: own(value, "expect")?,
            finality: value.get("final").and_then(Value::as_bool),
        })
    }

    fn accounts(&self) -> Vec<&str> {
        match &self.op {
            Op::Lock {
                sender, recipient, ..
            } => vec![sender, recipient],
            Op::Claim { who, .. } | Op::Refund { who, .. } | Op::TimeClaim { who, .. } => {
                vec![who]
            }
            Op::Transfer { who, to, .. } | Op::TimeLock { who, to, .. } => vec![who, to],
        }
    }
}

/// A plan.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The id.
    pub id: String,
    /// `pause`, `bound900` or `fork`.
    pub kind: String,
    /// The title.
    pub title: String,
    /// The chain's scenario (`pause`, `bound900`).
    pub chain: Option<Value>,
    /// The rules' least lock.
    pub min_lock_blocks: u32,
    /// The accounts the steps name.
    pub accounts: Vec<String>,
    /// The steps against the chain, or the common steps of a fork.
    pub steps: Vec<Step>,
    /// The steps of the losing branch (`fork`).
    pub loser: Vec<Step>,
    /// The steps of the winning branch (`fork`).
    pub winner: Vec<Step>,
    /// The whole ROOT each account is owed by a branch (`fork`): by branch, then account.
    pub credited: BTreeMap<String, BTreeMap<String, i64>>,
    /// How a `bound900` plan varies its chains.
    pub vary: Option<Value>,
}

impl Plan {
    /// Read a plan from its JSON text.
    pub fn parse(source: &str) -> Result<Plan, String> {
        let value: Value = serde_json::from_str(source).map_err(|e| format!("not JSON: {e}"))?;
        if value.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(format!("format is not {FORMAT}"));
        }
        let steps = |key: &str| -> Result<Vec<Step>, String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map_or(Ok(Vec::new()), |list| {
                    list.iter()
                        .enumerate()
                        .map(|(i, v)| Step::parse(v).map_err(|e| format!("{key} step {i}: {e}")))
                        .collect()
                })
        };
        let kind = own(&value, "kind")?;
        let mut plan = Plan {
            id: own(&value, "id")?,
            title: own(&value, "title")?,
            chain: value.get("chain").cloned(),
            min_lock_blocks: value
                .get("minLockBlocks")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or("minLockBlocks is a whole number")?,
            accounts: Vec::new(),
            steps: steps(if kind == "fork" { "common" } else { "steps" })?,
            loser: steps("loser")?,
            winner: steps("winner")?,
            credited: BTreeMap::new(),
            vary: value.get("vary").cloned(),
            kind,
        };
        if matches!(plan.kind.as_str(), "pause" | "bound900") && plan.chain.is_none() {
            return Err("a plan of this kind names its chain".to_owned());
        }
        if let Some(branches) = value.get("credited").and_then(Value::as_object) {
            for (branch, accounts) in branches {
                let mut by_account = BTreeMap::new();
                for (account, whole) in accounts.as_object().ok_or("credited is by account")? {
                    by_account.insert(account.clone(), whole.as_i64().ok_or("a credit is whole")?);
                }
                plan.credited.insert(branch.clone(), by_account);
            }
        }
        let mut names: Vec<String> =
            value
                .get("accounts")
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |list| {
                    list.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                });
        for step in plan.steps.iter().chain(&plan.loser).chain(&plan.winner) {
            for name in step.accounts() {
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_owned());
                }
            }
        }
        plan.accounts = names;
        Ok(plan)
    }

    /// The plan in a file.
    pub fn load(path: &Path) -> Result<Plan, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Plan::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// What one plan came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TwinReport {
    /// The plan's id (with the chain's number for a bound chain).
    pub id: String,
    /// Blocks of the chain (0 for a fork).
    pub blocks: usize,
    /// Steps judged.
    pub steps: u64,
    /// Steps accepted by the production rules.
    pub accepted: u64,
    /// Steps refused, by code.
    pub refused: BTreeMap<String, u64>,
    /// Blocks of the chain judged paused.
    pub paused_blocks: u64,
    /// The finalized height at the end of the chain.
    pub final_height: u32,
    /// The shape of the chain's pause and finality, as a line of text.
    pub shape: String,
    /// What went wrong.
    pub failures: Vec<String>,
}

/// The pause and the finalized height along a chain, in a few words.
fn shape_of(ctxs: &[Ctx]) -> String {
    let paused: Vec<u32> = ctxs.iter().filter(|c| c.paused).map(|c| c.height).collect();
    let advance = ctxs.iter().find(|c| c.finalized > 1);
    format!(
        "blocks {}..{}, paused heights {}, first block whose parent is past the anchor {}",
        ctxs.first().map_or(0, |c| c.height),
        ctxs.last().map_or(0, |c| c.height),
        match (paused.first(), paused.last()) {
            (Some(a), Some(b)) => format!("{a}..{b} ({} blocks)", paused.len()),
            _ => "none".to_owned(),
        },
        advance.map_or_else(
            || "none".to_owned(),
            |c| format!("{} (finalized {})", c.height, c.finalized)
        )
    )
}

impl TwinReport {
    /// Whether the plan passed.
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    /// The line of the report, as the twins print it.
    pub fn render(&self) -> String {
        self.render_for("ac-twin")
    }

    /// The line of the report under the name of the command that printed it.
    pub fn render_for(&self, command: &str) -> String {
        let refused: Vec<String> = self
            .refused
            .iter()
            .map(|(c, n)| format!("{c} {n}"))
            .collect();
        format!(
            "{command} {}: {} blocks ({} paused, finalized {} at the end; {}), {} steps: {} accepted, \
             refused [{}], {} failures\n",
            self.id,
            self.blocks,
            self.paused_blocks,
            self.final_height,
            self.shape,
            self.steps,
            self.accepted,
            refused.join(", "),
            self.failures.len()
        )
    }
}

/// The contexts of a chain's blocks: the height, the slot, the finalized height of the parent (the
/// anchor, height 1, before the first block) and the pause flag.
pub fn contexts(run: &SlotRun) -> Result<Vec<Ctx>, String> {
    let mut parent_final = 1;
    let mut out = Vec::new();
    for block in &run.blocks {
        let finality = block
            .finality
            .ok_or("the chain does not lift the finality fields: no finalized height to read")?;
        out.push(Ctx {
            height: block.height,
            slot: block.slot,
            finalized: parent_final,
            paused: finality.paused,
        });
        parent_final = finality.finalized;
    }
    Ok(out)
}

fn index_of(at: At, ctxs: &[Ctx]) -> Result<usize, String> {
    let paused: Vec<usize> = (0..ctxs.len()).filter(|i| ctxs[*i].paused).collect();
    let found = match at {
        At::Height(h) => ctxs.iter().position(|c| c.height == h),
        At::FirstPaused => paused.first().copied(),
        At::LastPaused => paused.last().copied(),
        At::AfterPause => paused.last().map(|i| i + 1).filter(|i| *i < ctxs.len()),
        At::Last => ctxs.len().checked_sub(1),
        At::Explicit(_) => None,
    };
    found.ok_or_else(|| format!("no block of the chain is {at:?}"))
}

/// The entries a run has named: locks and time-locked entries by name.
type Names = BTreeMap<String, EscrowId>;

/// Make and judge one step in `ctx`.
fn exec(rig: &mut Rig, step: &Step, ctx: &Ctx, names: &mut Names) -> Result<Sent, String> {
    let lookup = |names: &Names, name: &str| {
        names
            .get(name)
            .copied()
            .ok_or_else(|| format!("no lock or entry named {name:?} yet"))
    };
    let named_secret = |name: &str| -> [u8; 32] {
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, b"heartwood ac twin secret/");
        sha2::Digest::update(&mut hasher, name.as_bytes());
        sha2::Digest::finalize(hasher).into()
    };
    let sent = match &step.op {
        Op::Lock {
            sender,
            recipient,
            amount,
            secret,
            expiry,
        } => {
            let (sent, id) = rig
                .lock(
                    sender,
                    recipient,
                    u128::from(*amount) * ONE_ROOT,
                    &named_secret(secret),
                    expiry.at(ctx.height),
                    ctx,
                )
                .map_err(|e| format!("{e:?}"))?;
            if sent.code().is_none()
                && let Some(name) = &step.name
            {
                names.insert(name.clone(), id);
            }
            sent
        }
        Op::Claim { who, lock, secret } => {
            let secret = if secret == "wrong" {
                let mut s = named_secret("wrong");
                s[0] ^= 0xff;
                s
            } else {
                named_secret(secret)
            };
            rig.claim(who, lookup(&*names, lock)?, secret, ctx)
                .map_err(|e| format!("{e:?}"))?
        }
        Op::Refund { who, lock } => rig
            .refund(who, lookup(&*names, lock)?, ctx)
            .map_err(|e| format!("{e:?}"))?,
        Op::Transfer { who, to, amount } => rig
            .transfer(who, to, u128::from(*amount) * ONE_ROOT, ctx)
            .map_err(|e| format!("{e:?}"))?,
        Op::TimeLock {
            who,
            to,
            amount,
            unlock,
        } => {
            let (sent, id) = rig
                .time_lock(
                    who,
                    to,
                    u128::from(*amount) * ONE_ROOT,
                    unlock.at(ctx.slot),
                    ctx,
                )
                .map_err(|e| format!("{e:?}"))?;
            if sent.code().is_none()
                && let Some(name) = &step.name
            {
                names.insert(name.clone(), id);
            }
            sent
        }
        Op::TimeClaim { who, entry } => rig
            .time_claim(who, lookup(&*names, entry)?, ctx)
            .map_err(|e| format!("{e:?}"))?,
    };
    Ok(sent)
}

/// Judge `sent` against the step's expectation, counting it; the failure line when it differs.
fn judge(step: &Step, ctx: &Ctx, sent: &Sent, report: &mut TwinReport) {
    report.steps += 1;
    let got = sent.code().unwrap_or("ok");
    match sent.code() {
        None => report.accepted += 1,
        Some(code) => *report.refused.entry(code.to_owned()).or_default() += 1,
    }
    if got != step.expect {
        report.failures.push(format!(
            "{:?} at height {} (finalized {}, paused {}): expected {}, the production rules answer {got}",
            step.op, ctx.height, ctx.finalized, ctx.paused, step.expect
        ));
    }
}

/// Run a plan's steps against the contexts of a chain.
fn run_against_chain(plan: &Plan, id: &str, run: &SlotRun) -> Result<TwinReport, String> {
    let ctxs = contexts(run)?;
    let mut report = TwinReport {
        id: id.to_owned(),
        blocks: ctxs.len(),
        shape: shape_of(&ctxs),
        paused_blocks: u64::try_from(ctxs.iter().filter(|c| c.paused).count()).unwrap_or(0),
        final_height: run
            .blocks
            .last()
            .and_then(|b| b.finality)
            .map_or(0, |f| f.finalized),
        ..TwinReport::default()
    };
    let mut rig = Rig::new(&plan.accounts, plan.min_lock_blocks).map_err(|e| format!("{e:?}"))?;
    let mut order: Vec<(usize, &Step)> = Vec::new();
    for step in &plan.steps {
        order.push((index_of(step.at, &ctxs)?, step));
    }
    order.sort_by_key(|(index, _)| *index);
    let mut names = Names::new();
    let mut finals: Vec<(u32, bool, String)> = Vec::new();
    for (index, step) in order {
        let ctx = ctxs[index];
        let sent = exec(&mut rig, step, &ctx, &mut names)?;
        judge(step, &ctx, &sent, &mut report);
        if let (Some(want), None) = (step.finality, sent.code()) {
            finals.push((ctx.height, want, format!("{:?}", step.op)));
        }
    }
    // A claim's or a refund's block is final when the finalized height at the end reaches it.
    for (height, want, what) in finals {
        let is_final = height <= report.final_height;
        if is_final != want {
            report.failures.push(format!(
                "{what} at height {height}: its block is {} at the end of the chain (finalized {}), the plan says {}",
                if is_final { "final" } else { "not final" },
                report.final_height,
                if want { "final" } else { "not final" }
            ));
        }
    }
    Ok(report)
}

/// Build the chain of `chain` (a scenario of the finality release) and judge it.
fn build_chain(chain: &Value) -> Result<SlotRun, String> {
    let scenario = FinScenario::parse(&chain.to_string())?;
    let mut engines = engines_of(&scenario)?;
    let (run, verdicts) = run_scenario(&scenario, &mut engines)?;
    if !verdicts.differences.is_empty() {
        return Err(format!(
            "the chain {} differs from the reference or its expectations: {:?}",
            verdicts.id, verdicts.differences
        ));
    }
    Ok(run)
}

/// The `pause` twin: the chain with the forgers stopped and returning, and the asset steps under
/// its stall rule.
pub fn run_pause(plan: &Plan) -> Result<TwinReport, String> {
    let chain = plan.chain.as_ref().ok_or("no chain")?;
    let run = build_chain(chain)?;
    let mut report = run_against_chain(plan, &plan.id, &run)?;
    if report.paused_blocks == 0 {
        report.failures.push("the chain never pauses".to_owned());
    }
    let free_after = contexts(&run)?
        .iter()
        .rposition(|c| c.paused)
        .is_some_and(|i| i + 1 < run.blocks.len());
    if !free_after {
        report
            .failures
            .push("the pause does not lift before the chain ends".to_owned());
    }
    Ok(report)
}

/// The chain `n` of a `bound900` plan: the plan's chain with the seed of the chain and, as the
/// plan's `vary` asks, a number of forgers stopped at the start.
pub fn bound_chain(plan: &Plan, n: usize, seed: u64) -> Result<Value, String> {
    let mut chain = plan.chain.clone().ok_or("no chain")?;
    let object = chain.as_object_mut().ok_or("the chain is no object")?;
    let base = object
        .get("seed")
        .and_then(Value::as_str)
        .unwrap_or("ac900")
        .to_owned();
    object.insert("seed".to_owned(), json!(format!("{base}{seed}x{n}")));
    if let Some(vary) = &plan.vary {
        let max = vary.get("downMax").and_then(Value::as_u64).unwrap_or(0);
        let until = vary.get("until").and_then(Value::as_u64).unwrap_or(0);
        let mix = (u64::try_from(n).unwrap_or(0))
            .wrapping_mul(7)
            .wrapping_add(seed);
        let down = mix % (max + 1);
        let list: Vec<Value> = (1..=down)
            .map(|v| json!({ "validator": format!("v{v}"), "from": 1, "to": until }))
            .collect();
        object.insert("down".to_owned(), Value::Array(list));
    }
    Ok(chain)
}

/// The chains of a `bound900` plan, `chains` of them.
pub fn run_bound900(plan: &Plan, chains: usize, seed: u64) -> Result<Vec<TwinReport>, String> {
    let mut reports = Vec::new();
    for n in 0..chains {
        let chain = bound_chain(plan, n, seed)?;
        let run = build_chain(&chain)?;
        let mut report = run_against_chain(plan, &format!("{}#{}", plan.id, n + 1), &run)?;
        // No 900-block expiry becomes final within five rounds: the finalized height stays below
        // the least height at which a lock of the plan could expire.
        if report.final_height >= 903 {
            report
                .failures
                .push("the chain finalized a height a 900-block lock could expire at".to_owned());
        }
        reports.push(report);
    }
    Ok(reports)
}

/// The `fork` twin.
pub fn run_fork(plan: &Plan) -> Result<TwinReport, String> {
    let mut report = TwinReport {
        id: plan.id.clone(),
        ..TwinReport::default()
    };
    let mut rig = Rig::new(&plan.accounts, plan.min_lock_blocks).map_err(|e| format!("{e:?}"))?;
    let mut names = Names::new();
    let apply = |rig: &mut Rig, steps: &[Step], names: &mut Names, report: &mut TwinReport| {
        for step in steps {
            let At::Explicit(ctx) = step.at else {
                return Err("a fork step states its context".to_owned());
            };
            let sent = exec(rig, step, &ctx, names)?;
            judge(step, &ctx, &sent, report);
        }
        Ok::<(), String>(())
    };
    apply(&mut rig, &plan.steps, &mut names, &mut report)?;
    let fork_point = rig.clone();
    let before: BTreeMap<String, u128> = balances(&rig, &plan.accounts)?;
    // The losing branch under a scope of its own, then taken back by the production undo.
    rig.ledger.begin_scope();
    let mut loser_names = names.clone();
    apply(&mut rig, &plan.loser, &mut loser_names, &mut report)?;
    let after_loser = balances(&rig, &plan.accounts)?;
    let log = rig.ledger.end_scope();
    rig.ledger
        .restore(&log)
        .map_err(|e| format!("the losing branch could not be taken back: {e}"))?;
    if rig.ledger != fork_point.ledger {
        report.failures.push(
            "after the losing branch is taken back the state is not the fork point's".to_owned(),
        );
    }
    // The winning branch from the fork point, then again from a copy of it.
    let mut winner_names = names.clone();
    apply(&mut rig, &plan.winner, &mut winner_names, &mut report)?;
    let after_winner = balances(&rig, &plan.accounts)?;
    let mut again = fork_point.clone();
    let mut again_names = names.clone();
    let mut sink = TwinReport::default();
    apply(&mut again, &plan.winner, &mut again_names, &mut sink)?;
    if again.ledger != rig.ledger {
        report.failures.push(
            "the winning branch gives another state after the reorg than from the fork point"
                .to_owned(),
        );
    }
    // What each branch owes: the whole ROOT credited, as the plan states.
    for (branch, after) in [("loser", &after_loser), ("winner", &after_winner)] {
        for (account, want) in plan.credited.get(branch).into_iter().flatten() {
            let change = signed(after.get(account), before.get(account))?;
            let seen = i64::try_from((change + half()).div_euclid(ONE_I128)).unwrap_or(i64::MAX);
            if seen != *want {
                report.failures.push(format!(
                    "{branch} branch: {account} gains {seen} ROOT, the plan says {want}"
                ));
            }
        }
    }
    // The branches end the lock differently, and the state keeps only the winner's end.
    if after_loser == after_winner {
        report
            .failures
            .push("the two branches end the lock the same way".to_owned());
    }
    Ok(report)
}

const ONE_I128: i128 = 1_000_000_000_000_000_000;

fn half() -> i128 {
    ONE_I128 / 2
}

fn balances(rig: &Rig, names: &[String]) -> Result<BTreeMap<String, u128>, String> {
    names
        .iter()
        .map(|n| Ok((n.clone(), rig.balance(n).map_err(|e| format!("{e:?}"))?)))
        .collect()
}

fn signed(after: Option<&u128>, before: Option<&u128>) -> Result<i128, String> {
    let (a, b) = (after.copied().unwrap_or(0), before.copied().unwrap_or(0));
    Ok(i128::try_from(a).map_err(|_| "a balance")? - i128::try_from(b).map_err(|_| "a balance")?)
}

/// The directory of the plans.
pub fn plan_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/lockstep")
}

const USAGE_TWIN: &str = "usage: difftest ac-twin [--plan FILE]...";

/// `difftest ac-twin`: the twins of the pause and fork drills (the plans `pause-twin.json` and
/// `fork-twin.json` when none is named). The exit status is 0 when every step of every plan gives
/// the verdict the plan states, 1 otherwise, 2 for a wrong command line.
pub fn twin_main(args: Vec<String>) -> ExitCode {
    let mut plans: Vec<PathBuf> = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--plan", Some(file)) => plans.push(PathBuf::from(file)),
            _ => {
                eprintln!("{USAGE_TWIN}");
                return ExitCode::from(2);
            }
        }
    }
    if plans.is_empty() {
        plans = ["pause-twin.json", "fork-twin.json"]
            .iter()
            .map(|name| plan_dir().join(name))
            .collect();
    }
    let mut ok = true;
    for file in plans {
        let result = Plan::load(&file).and_then(|plan| match plan.kind.as_str() {
            "pause" => run_pause(&plan),
            "fork" => run_fork(&plan),
            other => Err(format!(
                "a plan of kind {other:?} is not a twin (see ac-l2h-900)"
            )),
        });
        match result {
            Ok(report) => {
                print!("{}", report.render());
                for failure in &report.failures {
                    println!("ac-twin {}: {failure}", report.id);
                }
                ok &= report.passed();
            }
            Err(message) => {
                println!("ac-twin {}: {message}", file.display());
                ok = false;
            }
        }
    }
    if ok {
        println!("ac-twin: every plan passed");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
