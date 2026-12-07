//! The checks and the generator arguments of the asset release's live runs.
//!
//! A run reads what the generator printed ([`Facts::note_output`]): a line `fact<TAB>kind<TAB>label
//! <TAB>value` for a value a later step or check needs (an asset id, an escrow id, a secret, an
//! offer id, a slot, an account) and a line `posted<TAB>operation<TAB>nonce N<TAB>sender<TAB>id
//! <TAB>size bytes` for each transaction it posted. A step's arguments may name them
//! ([`resolve`]), and the checks below read the nodes through [`AcReads`], the answers of the
//! node API as JSON, so that the pure parts are tested with canned answers and the run reads a real
//! node through the same trait.
//!
//! The kinds, each with the parameters [`well_formed`] asks for:
//!
//! - `asset-view`: members of `/asset` on one node: `asset` (a label or 64 hexadecimal digits) and any of
//!   `name`, `symbol`, `decimals`, `supply`, `issued`, `burned`, `migrated_out`, `locked`,
//!   `renounced` (a boolean), `hasMetadata` (a boolean).
//! - `asset-same`: `/asset` and `/asset/list` give the same asset on every node.
//! - `asset-balances`: `asset`, `accounts` (addresses or placeholders) and `each` (a decimal
//!   string): each account holds exactly that of the asset.
//! - `asset-exits`: `asset`, `count`, and optionally `memo` (the text the first exit carries):
//!   the exit query's rows, with the memo as text and as hexadecimal.
//! - `asset-digest-restored`: `reverted` (the blocks the run saw reverted) is read from the logs;
//!   when none was, the verdict says `NOT SHOWN` and passes (the headless twin judges the revert).
//! - `lock-view`: `lock` and any of `state`, `kind`, `amount`, `hasSecret`, `expiryFinal`.
//! - `account-locks`: `account` and `asRecipient`, `asSender` (the counts of the locks).
//! - `account-nonce`: `account` and `equals`.
//! - `stall-window`: `alertFromRound`, `pauseFromRound`: every node's `/finality/stall` level at
//!   the tip is the one the rounds say.
//! - `tx-view`: `op`, `index` (or `tx`, an id), and `memo`: the memo of the transaction in the
//!   node's view (in a block, or in the pool).
//! - `tx-absent`: `op`, `index` (or `tx`, an id): no node knows the transaction (it was left out of
//!   every block and evicted from every pool).
//!
//! The kinds of the identity release's runs (`nodes-agree`, `chain-has`, `txgen-ok`, `record-rel`
//! and the rest) are evaluated by [`crate::live_id::scenarios`].

use std::collections::BTreeMap;

use serde_json::Value;

use crate::scenario_id::ac_catalog::SEATS;

use super::exec::Verdict;
use super::run::Res;
use crate::scenario_id::ac_format::AcRun;
use crate::scenario_id::format::CheckSpec;

/// The seed of the generator's cast in a run: the run's name and the part the step names. A
/// sequence of stages shares one part, so that its nonces follow from the stages before it.
pub fn tx_seed(run: AcRun, part: &str) -> String {
    format!("{}-{part}", run.name())
}

/// What a run knows and the arguments of a step are filled from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    values: BTreeMap<(String, String), String>,
    /// The transactions the generator posted, as `(operation, sender, id)`, in order.
    pub posted: Vec<(String, String, String)>,
}

impl Facts {
    /// Read the lines of a generator call's output: its `fact` and `posted` lines. Gives how many
    /// facts and posted transactions were taken.
    pub fn note_output(&mut self, output: &str) -> (usize, usize) {
        let (mut facts, mut posted) = (0, 0);
        for line in output.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["fact", kind, label, value] => {
                    self.values.insert(
                        ((*kind).to_owned(), (*label).to_owned()),
                        (*value).to_owned(),
                    );
                    facts += 1;
                }
                ["posted", operation, _nonce, sender, id, _size, ..] => {
                    self.posted.push((
                        (*operation).to_owned(),
                        (*sender).to_owned(),
                        (*id).to_owned(),
                    ));
                    posted += 1;
                }
                _ => {}
            }
        }
        (facts, posted)
    }

    /// The value of the fact `kind` `label`.
    pub fn get(&self, kind: &str, label: &str) -> Option<&str> {
        self.values
            .get(&(kind.to_owned(), label.to_owned()))
            .map(String::as_str)
    }

    /// The id of the `index`-th transaction of `operation` the generator posted.
    pub fn posted_id(&self, operation: &str, index: usize) -> Option<&str> {
        self.posted
            .iter()
            .filter(|(op, _, _)| op == operation)
            .nth(index)
            .map(|(_, _, id)| id.as_str())
    }
}

/// What the run knows of the chain when a step fires.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Moment {
    /// The block at which the release takes effect: the one the chain shows (computed from the
    /// chain's own blocks with `activation::effective_block`, never from an entry's height), and
    /// until the chain shows it the first block of the activation round when no slot is missed.
    pub effective: Option<u32>,
    /// The tip's height.
    pub tip: u32,
    /// The slot of the block after the tip.
    pub slot: Option<u32>,
}

/// The last slot of the round that the slot `slot` lies in, the rounds being by slot, `SEATS`
/// slots long, the first from slot 0 (the block at height `h` is nominally in slot `h - 1`).
pub fn round_end_slot(slot: u32) -> u32 {
    (slot / SEATS).saturating_add(1).saturating_mul(SEATS) - 1
}

/// The syntax of an argument's placeholder, `Ok(())` for an argument that has none.
pub fn placeholder_syntax(arg: &str) -> Res<()> {
    let Some(rest) = arg.strip_prefix('@') else {
        return Ok(());
    };
    match rest {
        "activation" | "slot" | "round-end" => Ok(()),
        _ if rest
            .strip_prefix("tip+")
            .is_some_and(|n| n.parse::<u32>().is_ok()) =>
        {
            Ok(())
        }
        _ if rest.strip_prefix("fact:").is_some_and(|f| {
            let mut parts = f.splitn(2, ':');
            parts.next().is_some_and(|k| !k.is_empty())
                && parts.next().is_some_and(|l| !l.is_empty())
        }) =>
        {
            Ok(())
        }
        _ => Err(format!(
            "{arg:?} is not a placeholder: @activation, @slot, @round-end, @tip+N or @fact:KIND:LABEL"
        )),
    }
}

/// `args` with each placeholder filled in from `moment` and `facts`.
pub fn resolve(args: &[String], moment: &Moment, facts: &Facts) -> Res<Vec<String>> {
    args.iter()
        .map(|arg| {
            placeholder_syntax(arg)?;
            let Some(rest) = arg.strip_prefix('@') else {
                return Ok(arg.clone());
            };
            match rest {
                "activation" => moment
                    .effective
                    .map(|h| h.to_string())
                    .ok_or_else(|| format!("{arg}: the chain has not shown the effective block")),
                "slot" => moment
                    .slot
                    .map(|s| s.to_string())
                    .ok_or_else(|| format!("{arg}: the slot of the next block is not known")),
                "round-end" => moment
                    .slot
                    .map(|s| round_end_slot(s).to_string())
                    .ok_or_else(|| format!("{arg}: the slot of the next block is not known")),
                other => match other.strip_prefix("tip+") {
                    Some(n) => Ok(moment
                        .tip
                        .saturating_add(n.parse::<u32>().map_err(|e| e.to_string())?)
                        .to_string()),
                    None => {
                        let (kind, label) = other
                            .strip_prefix("fact:")
                            .and_then(|f| f.split_once(':'))
                            .ok_or_else(|| format!("{arg}: no such placeholder"))?;
                        facts
                            .get(kind, label)
                            .map(str::to_owned)
                            .ok_or_else(|| format!("{arg}: no generator step printed it"))
                    }
                },
            }
        })
        .collect()
}

/// The node API as the checks read it: each answer is the JSON the route gave.
pub trait AcReads {
    /// The nodes that answer.
    fn nodes(&self) -> Vec<u32>;
    /// `/asset` of `asset` (64 hexadecimal digits) on `node`.
    fn asset(&mut self, node: u32, asset: &str) -> Res<Value>;
    /// `/asset/list` on `node`.
    fn asset_list(&mut self, node: u32) -> Res<Value>;
    /// The balance of `asset` of the account at the address `account` on `node`.
    fn balance(&mut self, node: u32, account: &str, asset: &str) -> Res<u128>;
    /// `/asset/exits` of `asset` on `node`.
    fn exits(&mut self, node: u32, asset: &str) -> Res<Value>;
    /// `/lock` of `lock` on `node`.
    fn lock(&mut self, node: u32, lock: &str) -> Res<Value>;
    /// `/account/locks` of `account` on `node`.
    fn account_locks(&mut self, node: u32, account: &str) -> Res<Value>;
    /// The nonce of `account` on `node`.
    fn nonce(&mut self, node: u32, account: &str) -> Res<u64>;
    /// `/finality/stall` on `node`: the round of the tip and the level (`none`, `alert`, `pause`).
    fn stall(&mut self, node: u32) -> Res<(u32, String)>;
    /// `/block/transaction` of the transaction `id` on `node`.
    fn transaction(&mut self, node: u32, id: &str) -> Res<Value>;
    /// How many blocks the logs of `node` show reverted.
    fn reverted(&mut self, node: u32) -> Res<u32>;
    /// Whether `node` knows the transaction `id` (in a block or in its pool).
    fn transaction_known(&mut self, node: u32, id: &str) -> Res<bool>;
    /// Where `node` has the transaction `id`: `block@<height>`, `pool` or `absent`.
    fn place(&mut self, node: u32, id: &str) -> Res<String> {
        Ok(if self.transaction_known(node, id)? {
            "known"
        } else {
            "absent"
        }
        .to_owned())
    }
    /// The swaps in the pool of `node`.
    fn pool_swaps(&mut self, _node: u32) -> Res<PoolSwaps> {
        Err("this reader does not read the pool".to_owned())
    }
}

/// A swap in a pool: its id, its sender and its nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSwap {
    /// The transaction's id.
    pub id: String,
    /// The sender's address.
    pub sender: String,
    /// The transaction's nonce.
    pub nonce: u64,
}

/// What a node's pool holds, as far as the run reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PoolSwaps {
    /// The pool's transactions of every kind.
    pub total: u64,
    /// Its swaps (all of them when `partial` is false).
    pub swaps: Vec<PoolSwap>,
    /// Whether the pool held more than the run reads one by one: the swaps are those among the
    /// first transactions.
    pub partial: bool,
}

fn param<'a>(check: &'a CheckSpec, key: &str) -> Option<&'a Value> {
    check.params.get(key)
}

fn text<'a>(check: &'a CheckSpec, key: &str) -> Option<&'a str> {
    param(check, key).and_then(Value::as_str)
}

/// Whether a check's parameters are complete for its kind: `Ok(true)` for a kind of this module,
/// `Ok(false)` for a kind of the identity release's runs (its own `well_formed` judges it).
pub fn well_formed(check: &CheckSpec) -> Res<bool> {
    let need = |keys: &[&str]| -> Res<bool> {
        match keys.iter().find(|k| !check.params.contains_key(**k)) {
            Some(k) => Err(format!("the check {:?} needs {k:?}", check.kind)),
            None => Ok(true),
        }
    };
    match check.kind.as_str() {
        "asset-view" => {
            need(&["asset"])?;
            let any = [
                "name",
                "symbol",
                "decimals",
                "supply",
                "issued",
                "burned",
                "migrated_out",
                "locked",
                "renounced",
                "hasMetadata",
            ]
            .iter()
            .any(|k| check.params.contains_key(*k));
            if any {
                Ok(true)
            } else {
                Err("the check \"asset-view\" asks for no member".to_owned())
            }
        }
        "asset-same" => Ok(true),
        "asset-balances" => {
            need(&["asset", "accounts", "each"])?;
            match param(check, "accounts").and_then(Value::as_array) {
                Some(list) if !list.is_empty() && list.iter().all(Value::is_string) => Ok(true),
                _ => Err(
                    "the check \"asset-balances\" needs \"accounts\" to be a list of text"
                        .to_owned(),
                ),
            }
        }
        "asset-exits" => need(&["asset", "count"]),
        "asset-digest-restored" => Ok(true),
        "lock-view" => need(&["lock"]),
        "account-locks" => need(&["account"]),
        "account-nonce" => need(&["account", "equals"]),
        "stall-window" => need(&["alertFromRound", "pauseFromRound"]),
        "pool-dump" => need(&["label", "txs"]),
        "pool-clean" => need(&["txs"]),
        "tx-view" | "tx-absent" => {
            if check.params.contains_key("tx") {
                Ok(true)
            } else {
                need(&["op", "index"])
            }
        }
        _ => Ok(false),
    }
}

/// Fill the placeholders of a check's text parameters and give the check back.
pub fn resolve_check(check: &CheckSpec, moment: &Moment, facts: &Facts) -> Res<CheckSpec> {
    let mut out = check.clone();
    for value in out.params.values_mut() {
        resolve_value(value, moment, facts)?;
    }
    Ok(out)
}

fn resolve_value(value: &mut Value, moment: &Moment, facts: &Facts) -> Res<()> {
    match value {
        Value::String(s) if s.starts_with('@') => {
            let one = resolve(std::slice::from_ref(s), moment, facts)?;
            *s = one.into_iter().next().unwrap_or_default();
        }
        Value::Array(list) => {
            for item in list {
                resolve_value(item, moment, facts)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Evaluate a check of this module whose placeholders are filled in; `None` for another kind.
pub fn evaluate(reads: &mut dyn AcReads, check: &CheckSpec, facts: &Facts) -> Option<Verdict> {
    if let Err(error) = well_formed(check) {
        return Some(Verdict::fail(error));
    }
    let outcome = match check.kind.as_str() {
        "asset-view" => asset_view(reads, check),
        "asset-same" => asset_same(reads, check),
        "asset-balances" => asset_balances(reads, check),
        "asset-exits" => asset_exits(reads, check),
        "asset-digest-restored" => digest_restored(reads),
        "lock-view" => lock_view(reads, check),
        "account-locks" => account_locks(reads, check),
        "account-nonce" => account_nonce(reads, check),
        "stall-window" => stall_window(reads, check),
        "tx-view" => tx_view(reads, check, facts),
        "tx-absent" => tx_absent(reads, check, facts),
        "pool-dump" => pool_dump(reads, check),
        "pool-clean" => pool_clean(reads, check),
        _ => return None,
    };
    Some(outcome.unwrap_or_else(Verdict::fail))
}

fn first_node(reads: &dyn AcReads, check: &CheckSpec) -> Res<u32> {
    if let Some(node) = param(check, "node").and_then(Value::as_u64) {
        return u32::try_from(node).map_err(|e| e.to_string());
    }
    reads
        .nodes()
        .first()
        .copied()
        .ok_or_else(|| "no node answers".to_owned())
}

fn asset_of(check: &CheckSpec) -> Res<&str> {
    text(check, "asset").ok_or_else(|| "the check needs a text \"asset\"".to_owned())
}

/// The `asset` object of an answer of `/asset`.
fn asset_object(answer: &Value) -> Res<&Value> {
    answer
        .get("asset")
        .ok_or_else(|| "the answer has no asset".to_owned())
}

fn asset_view(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let answer = reads.asset(node, asset_of(check)?)?;
    let asset = asset_object(&answer)?;
    let mut wrong = Vec::new();
    let mut compare = |what: &str, got: Option<String>, want: String| {
        if got.as_deref() != Some(want.as_str()) {
            wrong.push(format!("{what}: {got:?}, expected {want:?}"));
        }
    };
    let string_of = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
    for (key, got) in [
        ("name", string_of(asset.get("name"))),
        ("symbol", string_of(asset.pointer("/currency/symbol"))),
        ("supply", string_of(asset.get("supply"))),
        ("issued", string_of(asset.pointer("/counters/issued"))),
        ("burned", string_of(asset.pointer("/counters/burned"))),
        (
            "migrated_out",
            string_of(asset.pointer("/counters/migrated_out")),
        ),
        ("locked", string_of(asset.get("locked"))),
    ] {
        if let Some(want) = param(check, key) {
            let want = want
                .as_str()
                .map_or_else(|| want.to_string(), str::to_owned);
            compare(key, got, want);
        }
    }
    if let Some(want) = param(check, "decimals") {
        let got = asset.pointer("/currency/decimals").map(Value::to_string);
        compare("decimals", got, want.to_string());
    }
    if let Some(want) = param(check, "renounced").and_then(Value::as_bool) {
        let got = asset
            .pointer("/authorities/asset")
            .map(|a| a == "renounced");
        compare("renounced", got.map(|b| b.to_string()), want.to_string());
    }
    if let Some(want) = param(check, "hasMetadata").and_then(Value::as_bool) {
        let got = asset.get("metadata").map(|m| !m.is_null());
        compare("hasMetadata", got.map(|b| b.to_string()), want.to_string());
    }
    // The books must balance whatever else is asked: hosted = issued - burned - migrated_out.
    let number = |p: &str| -> Option<u128> { asset.pointer(p)?.as_str()?.parse().ok() };
    if let (Some(i), Some(b), Some(m), Some(h)) = (
        number("/counters/issued"),
        number("/counters/burned"),
        number("/counters/migrated_out"),
        number("/counters/hosted"),
    ) && i.checked_sub(b).and_then(|r| r.checked_sub(m)) != Some(h)
    {
        wrong.push(format!(
            "hosted {h} is not issued {i} - burned {b} - migrated_out {m}"
        ));
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("node {node}: the asset's members are as asked"))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

fn asset_same(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let _ = check;
    let nodes = reads.nodes();
    let mut seen: Vec<(u32, String)> = Vec::new();
    for node in &nodes {
        let list = reads.asset_list(*node)?;
        let assets = list
            .get("assets")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("node {node}: /asset/list has no assets"))?;
        let mut rendered = String::new();
        for asset in assets {
            let id = asset
                .pointer("/currency/metadata/asset_id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("node {node}: an asset has no id"))?;
            let one = reads.asset(*node, id)?;
            if asset_object(&one)? != asset {
                return Ok(Verdict::fail(format!(
                    "node {node}: /asset and /asset/list differ for {id}"
                )));
            }
            rendered.push_str(&asset.to_string());
        }
        seen.push((*node, rendered));
    }
    let Some((first_node, first)) = seen.first() else {
        return Err("no node answers".to_owned());
    };
    let differing: Vec<u32> = seen
        .iter()
        .filter(|(_, text)| text != first)
        .map(|(n, _)| *n)
        .collect();
    Ok(if differing.is_empty() {
        Verdict::pass(format!("/asset is identical on {} nodes", seen.len()))
    } else {
        Verdict::fail(format!(
            "nodes {differing:?} answer differently from node {first_node}"
        ))
    })
}

fn asset_balances(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let asset = asset_of(check)?;
    let each: u128 = text(check, "each")
        .ok_or("\"each\" is a decimal string")?
        .parse()
        .map_err(|_| "\"each\" is not a number".to_owned())?;
    let accounts = param(check, "accounts")
        .and_then(Value::as_array)
        .ok_or("\"accounts\" is a list")?;
    let mut wrong = Vec::new();
    for account in accounts.iter().filter_map(Value::as_str) {
        let held = reads.balance(node, account, asset)?;
        if held != each {
            wrong.push(format!("{account} holds {held}, expected {each}"));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("{} accounts hold {each} each", accounts.len()))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

fn asset_exits(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let answer = reads.exits(node, asset_of(check)?)?;
    let want = param(check, "count")
        .and_then(Value::as_u64)
        .ok_or("\"count\" is a number")?;
    let rows = answer
        .get("exits")
        .and_then(Value::as_array)
        .ok_or("the answer has no exits")?;
    let mut wrong = Vec::new();
    if rows.len() as u64 != want {
        wrong.push(format!("{} exits, expected {want}", rows.len()));
    }
    if let Some(memo) = text(check, "memo") {
        let row = rows.first().ok_or("no exit to read a memo from")?;
        let as_text = row.pointer("/memo/text").and_then(Value::as_str);
        let as_hex = row.pointer("/memo/hex").and_then(Value::as_str);
        let hex_of: String = memo.bytes().map(|b| format!("{b:02x}")).collect();
        if as_text != Some(memo) || as_hex != Some(hex_of.as_str()) {
            wrong.push(format!(
                "the memo is {as_text:?} / {as_hex:?}, expected {memo:?}"
            ));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("{} exits as asked", rows.len()))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

fn digest_restored(reads: &mut dyn AcReads) -> Res<Verdict> {
    let mut reverted = 0;
    for node in reads.nodes() {
        reverted += reads.reverted(node)?;
    }
    Ok(if reverted == 0 {
        Verdict::pass("NOT SHOWN: the run reverted no block; the headless twin judges the revert")
    } else {
        Verdict::pass(format!(
            "{reverted} reverted blocks seen; the digests agree at the tip is judged by nodes-agree"
        ))
    })
}

fn lock_view(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let id = text(check, "lock").ok_or("\"lock\" is text")?;
    let answer = reads.lock(node, id)?;
    let lock = answer.get("lock").ok_or("the answer has no lock")?;
    let mut wrong = Vec::new();
    for key in ["state", "kind", "amount"] {
        if let Some(want) = text(check, key) {
            let got = lock.get(key).and_then(Value::as_str);
            if got != Some(want) {
                wrong.push(format!("{key}: {got:?}, expected {want:?}"));
            }
        }
    }
    if let Some(want) = param(check, "hasSecret").and_then(Value::as_bool) {
        let got = lock.get("secret").is_some_and(|s| !s.is_null());
        if got != want {
            wrong.push(format!("hasSecret: {got}, expected {want}"));
        }
    }
    if let Some(want) = param(check, "expiryFinal").and_then(Value::as_bool) {
        let got = lock.get("expiry_final").and_then(Value::as_bool);
        if got != Some(want) {
            wrong.push(format!("expiryFinal: {got:?}, expected {want}"));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("lock {id} is as asked"))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

fn account_locks(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let account = text(check, "account").ok_or("\"account\" is text")?;
    let answer = reads.account_locks(node, account)?;
    let rows = answer
        .get("locks")
        .and_then(Value::as_array)
        .ok_or("the answer has no locks")?;
    let count = |role: &str| {
        rows.iter()
            .filter(|row| row.get("role").and_then(Value::as_str) == Some(role))
            .count() as u64
    };
    let mut wrong = Vec::new();
    for (key, role) in [("asRecipient", "recipient"), ("asSender", "sender")] {
        if let Some(want) = param(check, key).and_then(Value::as_u64)
            && count(role) != want
        {
            wrong.push(format!("{key}: {}, expected {want}", count(role)));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("{account}: {} locks as asked", rows.len()))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

fn account_nonce(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let account = text(check, "account").ok_or("\"account\" is text")?;
    let want = param(check, "equals")
        .and_then(Value::as_u64)
        .ok_or("\"equals\" is a number")?;
    let got = reads.nonce(node, account)?;
    Ok(if got == want {
        Verdict::pass(format!("{account} is at nonce {got}"))
    } else {
        Verdict::fail(format!("{account} is at nonce {got}, expected {want}"))
    })
}

fn stall_window(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let number = |key: &str| -> Res<u32> {
        param(check, key)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("{key:?} is a round number"))
    };
    let (alert, pause) = (number("alertFromRound")?, number("pauseFromRound")?);
    let mut wrong = Vec::new();
    let nodes = reads.nodes();
    for node in &nodes {
        let (round, level) = reads.stall(*node)?;
        let want = match round {
            r if r >= pause => "pause",
            r if r >= alert => "alert",
            _ => "none",
        };
        if level != want {
            wrong.push(format!(
                "node {node}: level {level:?} in round {round}, expected {want:?}"
            ));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!(
            "{} nodes show the level the rounds say",
            nodes.len()
        ))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

/// The id of the transaction a check names: `tx` (an id, usually `@fact:tx:LABEL` filled in), or
/// `op` and `index` (the `index`-th transaction of that operation the generator posted).
fn transaction_named<'a>(check: &'a CheckSpec, facts: &'a Facts) -> Res<&'a str> {
    if let Some(id) = text(check, "tx") {
        return Ok(id);
    }
    let op = text(check, "op").ok_or("\"op\" is text")?;
    let index = param(check, "index")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("\"index\" is a number")?;
    facts
        .posted_id(op, index)
        .ok_or_else(|| format!("the generator posted no transaction {index} of {op}"))
}

fn tx_absent(reads: &mut dyn AcReads, check: &CheckSpec, facts: &Facts) -> Res<Verdict> {
    let id = transaction_named(check, facts)?;
    let mut known = Vec::new();
    for node in reads.nodes() {
        if reads.transaction_known(node, id)? {
            known.push(node);
        }
    }
    Ok(if known.is_empty() {
        Verdict::pass(format!("no node knows transaction {id}"))
    } else {
        Verdict::fail(format!("nodes {known:?} know transaction {id}"))
    })
}

/// The ids a check's `txs` names, with the names of `names` (or the first eight digits of the id).
fn named_txs(check: &CheckSpec) -> Res<Vec<(String, String)>> {
    let ids: Vec<&str> = param(check, "txs")
        .and_then(Value::as_array)
        .ok_or("the check needs \"txs\", a list of transaction ids")?
        .iter()
        .map(|v| v.as_str().ok_or("a transaction id is text"))
        .collect::<Result<_, _>>()?;
    let names: Vec<&str> = param(check, "names")
        .and_then(Value::as_array)
        .map(|l| l.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    Ok(ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            (
                names
                    .get(i)
                    .map_or_else(|| id.chars().take(8).collect(), |n| (*n).to_owned()),
                (*id).to_owned(),
            )
        })
        .collect())
}

fn short(text: &str) -> String {
    let tail: String = text
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    tail
}

/// `pool-dump`: the swaps in the pool of every node (id, sender, nonce) and where the named
/// transactions are, recorded in the verdict's detail. It fails only for a pool it cannot read.
fn pool_dump(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let label = text(check, "label").unwrap_or("pool");
    let named = named_txs(check)?;
    let mut parts = Vec::new();
    for node in reads.nodes() {
        let dump = reads
            .pool_swaps(node)
            .map_err(|e| format!("node {node}: the pool is unreadable: {e}"))?;
        let swaps: Vec<String> = dump
            .swaps
            .iter()
            .map(|s| {
                format!(
                    "{}..{} {}/nonce {}",
                    &s.id[..8.min(s.id.len())],
                    short(&s.id),
                    short(&s.sender),
                    s.nonce
                )
            })
            .collect();
        let held: Vec<String> = named
            .iter()
            .map(|(name, id)| {
                format!(
                    "{name}={}",
                    if dump.swaps.iter().any(|s| s.id == *id) {
                        "in-pool"
                    } else {
                        "not-in-pool"
                    }
                )
            })
            .collect();
        parts.push(format!(
            "node{node}: {} transactions{}, swaps [{}], {}",
            dump.total,
            if dump.partial {
                " (swaps of the first ones only)"
            } else {
                ""
            },
            swaps.join(", "),
            held.join(" ")
        ));
    }
    Ok(Verdict::pass(format!("{label}: {}", parts.join(" | "))))
}

/// `pool-clean`: one of the named swaps is in a block, so the offer's nonce is spent; no node's pool
/// may still hold either named swap. A swap still held is a fault of the pool, said so.
fn pool_clean(reads: &mut dyn AcReads, check: &CheckSpec) -> Res<Verdict> {
    let named = named_txs(check)?;
    let nodes = reads.nodes();
    let mut mined: Option<(String, String)> = None;
    for (name, id) in &named {
        for node in &nodes {
            let place = reads.place(*node, id)?;
            if place.starts_with("block@") {
                mined = Some((name.clone(), place));
            }
        }
    }
    let Some((mined_name, at)) = mined else {
        return Ok(Verdict::fail(
            "neither named swap is in a block, so there is nothing spent to check".to_owned(),
        ));
    };
    let mut stale = Vec::new();
    for node in &nodes {
        let dump = reads.pool_swaps(*node)?;
        for (name, id) in &named {
            if dump.swaps.iter().any(|s| s.id == *id) {
                stale.push(format!("node {node} still holds the swap {name} ({id})"));
            }
        }
    }
    Ok(if stale.is_empty() {
        Verdict::pass(format!(
            "no pool holds either swap; {mined_name} was mined ({at})"
        ))
    } else {
        Verdict::fail(format!(
            "POOL FAULT: {}: the swap {mined_name} is in a block ({at}), so the offer's nonce is spent and the pool should have dropped the other at the next tip (assets.md section 13)",
            stale.join("; ")
        ))
    })
}

fn tx_view(reads: &mut dyn AcReads, check: &CheckSpec, facts: &Facts) -> Res<Verdict> {
    let node = first_node(reads, check)?;
    let id = transaction_named(check, facts)?;
    let answer = reads.transaction(node, id)?;
    let mut wrong = Vec::new();
    if let Some(memo) = text(check, "memo") {
        let got = answer
            .pointer("/transaction/metadata/memo")
            .or_else(|| answer.pointer("/transaction/memo"))
            .and_then(Value::as_str);
        if got != Some(memo) {
            wrong.push(format!("the memo is {got:?}, expected {memo:?}"));
        }
    }
    Ok(if wrong.is_empty() {
        Verdict::pass(format!("transaction {id} as asked"))
    } else {
        Verdict::fail(wrong.join("; "))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(kind: &str, params: Value) -> CheckSpec {
        CheckSpec {
            kind: kind.to_owned(),
            params: params
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// Canned answers of two nodes.
    #[derive(Default)]
    struct Canned {
        asset: BTreeMap<u32, Value>,
        reverted: u32,
        stall: BTreeMap<u32, (u32, String)>,
        exits: Value,
        nonce: u64,
    }

    impl AcReads for Canned {
        fn nodes(&self) -> Vec<u32> {
            self.asset.keys().copied().collect()
        }
        fn asset(&mut self, node: u32, _: &str) -> Res<Value> {
            Ok(json!({ "asset": self.asset[&node].clone() }))
        }
        fn asset_list(&mut self, node: u32) -> Res<Value> {
            Ok(json!({ "assets": [self.asset[&node].clone()] }))
        }
        fn balance(&mut self, _: u32, account: &str, _: &str) -> Res<u128> {
            Ok(if account == "short" { 3 } else { 1_000 })
        }
        fn exits(&mut self, _: u32, _: &str) -> Res<Value> {
            Ok(self.exits.clone())
        }
        fn lock(&mut self, _: u32, _: &str) -> Res<Value> {
            Ok(
                json!({ "lock": { "state": "open", "kind": "htlc", "amount": "500", "secret": null, "expiry_final": false } }),
            )
        }
        fn account_locks(&mut self, _: u32, _: &str) -> Res<Value> {
            Ok(
                json!({ "locks": [ { "role": "recipient" }, { "role": "recipient" }, { "role": "sender" } ] }),
            )
        }
        fn nonce(&mut self, _: u32, _: &str) -> Res<u64> {
            Ok(self.nonce)
        }
        fn stall(&mut self, node: u32) -> Res<(u32, String)> {
            Ok(self.stall[&node].clone())
        }
        fn transaction(&mut self, _: u32, _: &str) -> Res<Value> {
            Ok(json!({ "transaction": { "metadata": { "memo": "dest" } } }))
        }
        fn reverted(&mut self, _: u32) -> Res<u32> {
            Ok(self.reverted)
        }
        fn transaction_known(&mut self, node: u32, _: &str) -> Res<bool> {
            Ok(self.nonce == 99 && node == 2)
        }
    }

    fn gold() -> Value {
        json!({
            "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": "ab".repeat(32) } },
            "counters": { "issued": "1000", "burned": "10", "migrated_out": "5", "hosted": "985" },
            "supply": "985", "name": "Gold", "locked": "0",
            "authorities": { "asset": "renounced" }, "metadata": null
        })
    }

    fn two_nodes(a: Value, b: Value) -> Canned {
        Canned {
            asset: BTreeMap::from([(1, a), (2, b)]),
            ..Canned::default()
        }
    }

    #[test]
    fn the_output_of_the_generator_gives_facts_and_posted_transactions() {
        let mut facts = Facts::default();
        let output = "posted\tASSET_CREATE\tnonce 1\ttice1x\taa\t300 bytes\nfact\tasset\tfirst\tabcd\nposted\tASSET_EXIT\tnonce 2\ttice1y\tbb\t90 bytes\nnoise\n";
        assert_eq!(facts.note_output(output), (1, 2));
        assert_eq!(facts.get("asset", "first"), Some("abcd"));
        assert_eq!(facts.posted_id("ASSET_EXIT", 0), Some("bb"));
        assert_eq!(facts.posted_id("ASSET_EXIT", 1), None);
    }

    #[test]
    fn a_placeholder_is_filled_from_the_moment_and_the_facts_or_the_step_is_refused() {
        let mut facts = Facts::default();
        facts.note_output("fact\tlock\tmultisig-0\t11\n");
        let moment = Moment {
            effective: Some(54),
            tip: 70,
            slot: Some(70),
        };
        let args: Vec<String> = [
            "--activation",
            "@activation",
            "--slot",
            "@slot",
            "--slot",
            "@round-end",
            "--expiry",
            "@tip+25",
            "--lock",
            "@fact:lock:multisig-0",
            "plain",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            resolve(&args, &moment, &facts).unwrap(),
            [
                "--activation",
                "54",
                "--slot",
                "70",
                "--slot",
                "105",
                "--expiry",
                "95",
                "--lock",
                "11",
                "plain"
            ]
        );
        // The round of slot 105 ends at slot 105; slot 106 opens round 3, which ends at 158.
        assert_eq!(
            [0, 52, 53, 70, 105, 106].map(round_end_slot),
            [52, 52, 105, 105, 105, 158]
        );
        for bad in ["@", "@nothing", "@tip+x", "@fact:lock", "@fact::x"] {
            assert!(placeholder_syntax(bad).is_err(), "{bad}");
        }
        let missing = resolve(&["@fact:lock:none".to_owned()], &moment, &facts);
        assert!(
            missing
                .unwrap_err()
                .contains("no generator step printed it")
        );
        let early = resolve(&["@activation".to_owned()], &Moment::default(), &facts);
        assert!(early.unwrap_err().contains("not shown"));
    }

    #[test]
    fn the_parameters_of_each_kind_are_asked_for_when_the_file_is_loaded() {
        assert_eq!(
            well_formed(&check(
                "asset-view",
                json!({"asset": "first", "name": "Gold"})
            )),
            Ok(true)
        );
        assert!(well_formed(&check("asset-view", json!({"asset": "first"}))).is_err());
        assert!(well_formed(&check("asset-balances", json!({"asset": "a", "each": "1"}))).is_err());
        assert!(
            well_formed(&check(
                "asset-balances",
                json!({"asset": "a", "each": "1", "accounts": []})
            ))
            .is_err()
        );
        assert!(well_formed(&check("stall-window", json!({"alertFromRound": 2}))).is_err());
        assert_eq!(well_formed(&check("asset-same", json!({}))), Ok(true));
        assert_eq!(
            well_formed(&check("nodes-agree", json!({"within": 1}))),
            Ok(false)
        );
    }

    #[test]
    fn an_asset_view_compares_what_is_asked_and_the_books_always() {
        let mut reads = two_nodes(gold(), gold());
        let ok = check(
            "asset-view",
            json!({"asset": "x", "name": "Gold", "symbol": "GLD", "decimals": 2, "issued": "1000", "migrated_out": "5", "renounced": true, "hasMetadata": false}),
        );
        assert!(evaluate(&mut reads, &ok, &Facts::default()).unwrap().ok);
        let wrong = check(
            "asset-view",
            json!({"asset": "x", "name": "Silver", "burned": "11"}),
        );
        let verdict = evaluate(&mut reads, &wrong, &Facts::default()).unwrap();
        assert!(
            !verdict.ok && verdict.detail.contains("name") && verdict.detail.contains("burned")
        );
        let mut broken = gold();
        broken["counters"]["hosted"] = json!("986");
        let mut reads = two_nodes(broken.clone(), broken);
        let verdict = evaluate(&mut reads, &ok, &Facts::default()).unwrap();
        assert!(
            !verdict.ok && verdict.detail.contains("hosted"),
            "{verdict:?}"
        );
    }

    #[test]
    fn the_asset_is_the_same_on_every_node_or_the_nodes_that_differ_are_named() {
        let same = check("asset-same", json!({}));
        let mut reads = two_nodes(gold(), gold());
        assert!(evaluate(&mut reads, &same, &Facts::default()).unwrap().ok);
        let mut other = gold();
        other["counters"]["burned"] = json!("11");
        let mut reads = two_nodes(gold(), other);
        let verdict = evaluate(&mut reads, &same, &Facts::default()).unwrap();
        assert!(!verdict.ok && verdict.detail.contains("[2]"), "{verdict:?}");
    }

    #[test]
    fn balances_exits_locks_nonces_and_the_stall_level_are_judged_as_asked() {
        let facts = Facts::default();
        let mut reads = Canned {
            exits: json!({ "exits": [ { "memo": { "text": "dest", "hex": "64657374" } } ] }),
            nonce: 4,
            ..two_nodes(gold(), gold())
        };
        let balances = check(
            "asset-balances",
            json!({"asset": "x", "each": "1000", "accounts": ["a", "b"]}),
        );
        assert!(evaluate(&mut reads, &balances, &facts).unwrap().ok);
        let short = check(
            "asset-balances",
            json!({"asset": "x", "each": "1000", "accounts": ["a", "short"]}),
        );
        assert!(!evaluate(&mut reads, &short, &facts).unwrap().ok);
        let exits = check(
            "asset-exits",
            json!({"asset": "x", "count": 1, "memo": "dest"}),
        );
        assert!(evaluate(&mut reads, &exits, &facts).unwrap().ok);
        let more = check("asset-exits", json!({"asset": "x", "count": 2}));
        assert!(!evaluate(&mut reads, &more, &facts).unwrap().ok);
        let lock = check(
            "lock-view",
            json!({"lock": "l", "state": "open", "kind": "htlc", "hasSecret": false, "expiryFinal": false}),
        );
        assert!(evaluate(&mut reads, &lock, &facts).unwrap().ok);
        let locks = check(
            "account-locks",
            json!({"account": "a", "asRecipient": 2, "asSender": 1}),
        );
        assert!(evaluate(&mut reads, &locks, &facts).unwrap().ok);
        let nonce = check("account-nonce", json!({"account": "a", "equals": 4}));
        assert!(evaluate(&mut reads, &nonce, &facts).unwrap().ok);
        let stall = check(
            "stall-window",
            json!({"alertFromRound": 2, "pauseFromRound": 3}),
        );
        reads.stall = BTreeMap::from([(1, (3, "pause".to_owned())), (2, (3, "pause".to_owned()))]);
        assert!(evaluate(&mut reads, &stall, &facts).unwrap().ok);
        reads.stall.insert(2, (3, "alert".to_owned()));
        let verdict = evaluate(&mut reads, &stall, &facts).unwrap();
        assert!(!verdict.ok && verdict.detail.contains("node 2"));
    }

    #[test]
    fn the_memo_of_a_posted_transaction_is_read_from_the_view_and_a_revert_not_seen_is_said() {
        let mut facts = Facts::default();
        facts.note_output("posted\tASSET_EXIT\tnonce 1\ttice1y\tbb\t90 bytes\n");
        let mut reads = two_nodes(gold(), gold());
        let view = check(
            "tx-view",
            json!({"op": "ASSET_EXIT", "index": 0, "memo": "dest"}),
        );
        assert!(evaluate(&mut reads, &view, &facts).unwrap().ok);
        let absent = check(
            "tx-view",
            json!({"op": "ASSET_EXIT", "index": 3, "memo": "dest"}),
        );
        assert!(!evaluate(&mut reads, &absent, &facts).unwrap().ok);
        let gone = check("tx-absent", json!({"op": "ASSET_EXIT", "index": 0}));
        assert!(evaluate(&mut reads, &gone, &facts).unwrap().ok);
        let verdict = evaluate(
            &mut reads,
            &check("asset-digest-restored", json!({})),
            &facts,
        )
        .unwrap();
        assert!(verdict.ok && verdict.detail.starts_with("NOT SHOWN"));
        assert!(
            evaluate(
                &mut reads,
                &check("nodes-agree", json!({"within": 1})),
                &facts
            )
            .is_none()
        );
    }

    #[test]
    fn the_seed_of_a_sequence_is_the_run_and_the_part() {
        assert_eq!(tx_seed(AcRun::Ac1, "assets"), "ac-1-assets");
        assert_ne!(tx_seed(AcRun::Ac1, "assets"), tx_seed(AcRun::Ac2, "assets"));
    }

    /// Reads in which each node's pool and the places of the transactions are given.
    struct PoolReads {
        nodes: Vec<u32>,
        pools: Vec<(u32, Vec<&'static str>)>,
        mined: Vec<(&'static str, u32)>,
    }

    impl AcReads for PoolReads {
        fn nodes(&self) -> Vec<u32> {
            self.nodes.clone()
        }
        fn asset(&mut self, _: u32, _: &str) -> Res<Value> {
            unreachable!()
        }
        fn asset_list(&mut self, _: u32) -> Res<Value> {
            unreachable!()
        }
        fn balance(&mut self, _: u32, _: &str, _: &str) -> Res<u128> {
            unreachable!()
        }
        fn exits(&mut self, _: u32, _: &str) -> Res<Value> {
            unreachable!()
        }
        fn lock(&mut self, _: u32, _: &str) -> Res<Value> {
            unreachable!()
        }
        fn account_locks(&mut self, _: u32, _: &str) -> Res<Value> {
            unreachable!()
        }
        fn nonce(&mut self, _: u32, _: &str) -> Res<u64> {
            unreachable!()
        }
        fn stall(&mut self, _: u32) -> Res<(u32, String)> {
            unreachable!()
        }
        fn transaction(&mut self, _: u32, _: &str) -> Res<Value> {
            unreachable!()
        }
        fn reverted(&mut self, _: u32) -> Res<u32> {
            unreachable!()
        }
        fn transaction_known(&mut self, node: u32, id: &str) -> Res<bool> {
            Ok(self.place(node, id)? != "absent")
        }
        fn place(&mut self, node: u32, id: &str) -> Res<String> {
            if let Some((_, h)) = self.mined.iter().find(|(m, _)| *m == id) {
                return Ok(format!("block@{h}"));
            }
            let held = self
                .pools
                .iter()
                .any(|(n, ids)| *n == node && ids.contains(&id));
            Ok(if held { "pool" } else { "absent" }.to_owned())
        }
        fn pool_swaps(&mut self, node: u32) -> Res<PoolSwaps> {
            let ids = self
                .pools
                .iter()
                .find(|(n, _)| *n == node)
                .map(|(_, i)| i.clone())
                .unwrap_or_default();
            Ok(PoolSwaps {
                total: ids.len() as u64,
                swaps: ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| PoolSwap {
                        id: (*id).to_owned(),
                        sender: format!("tice1taker{i}"),
                        nonce: 1,
                    })
                    .collect(),
                partial: false,
            })
        }
    }

    #[test]
    fn the_missed_slots_check_reads_the_near_lock_in_both_runs() {
        use crate::live_id::ac_ladder::{self, StageRecipe, StageRun};
        use crate::scenario_id::{ac_catalog, ac_format::AcRun};

        let root = ac_catalog::default_dir();
        let ladder = StageRecipe::load(&ac_ladder::default_dir(), StageRun::Ladder).unwrap();
        for (run, files) in [
            ("ac-2", ac_catalog::load_run(&root, AcRun::Ac2).unwrap()),
            ("ac-ladder", ladder.mix(&root).unwrap()),
        ] {
            let scenario = files.iter().find(|f| f.id.label() == "S-AC2-05").unwrap();
            let settled = scenario.steps.iter().find(|s| s.name == "settled").unwrap();
            let absent = settled
                .checks
                .iter()
                .find(|c| c.kind == "tx-absent")
                .unwrap();

            let mut facts = Facts::default();
            for n in 0..5 {
                facts.note_output(&format!(
                    "posted\tTIME_LOCK_TRANSFER\tnonce 1\tsender\tprior-{n}\t90 bytes"
                ));
            }
            if run == "ac-ladder" {
                facts.note_output("posted\tTIME_LOCK_TRANSFER\tnonce 6\tsender\tdriver\t90 bytes");
            }
            facts.note_output(concat!(
                "posted\tTIME_LOCK_TRANSFER\tnonce 2\tsender\tnear\t90 bytes\n",
                "fact\ttx\tlock-near\tnear",
            ));
            let resolved = resolve_check(absent, &Moment::default(), &facts).unwrap();
            let mut reads = PoolReads {
                nodes: vec![1],
                pools: Vec::new(),
                mined: vec![("driver", 118)],
            };
            let verdict = evaluate(&mut reads, &resolved, &facts).unwrap();
            assert!(verdict.ok, "{run}: {}", verdict.detail);

            reads.pools.push((1, vec!["near"]));
            let verdict = evaluate(&mut reads, &resolved, &facts).unwrap();
            assert!(!verdict.ok, "{run}: {}", verdict.detail);
        }
    }

    #[test]
    fn the_pool_dump_records_every_nodes_swaps_and_the_pool_check_fails_for_a_swap_that_stays() {
        let facts = Facts::default();
        let dump = check(
            "pool-dump",
            json!({"label": "after-post", "txs": ["aaaa1111", "bbbb2222"], "names": ["first", "second"]}),
        );
        let mut reads = PoolReads {
            nodes: vec![1, 2],
            pools: vec![(1, vec!["bbbb2222"]), (2, vec!["aaaa1111", "bbbb2222"])],
            mined: Vec::new(),
        };
        let verdict = evaluate(&mut reads, &dump, &facts).unwrap();
        assert!(verdict.ok, "{}", verdict.detail);
        assert!(
            verdict.detail.contains("node1: 1 transactions"),
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("first=not-in-pool second=in-pool"),
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("node2: 2 transactions"),
            "{}",
            verdict.detail
        );
        // The first swap is mined; node 2 still holds the second: a fault of the pool, said so.
        let clean = check(
            "pool-clean",
            json!({"txs": ["aaaa1111", "bbbb2222"], "names": ["first", "second"]}),
        );
        reads.mined = vec![("aaaa1111", 142)];
        reads.pools = vec![(1, vec![]), (2, vec!["bbbb2222"])];
        let verdict = evaluate(&mut reads, &clean, &facts).unwrap();
        assert!(!verdict.ok);
        assert!(verdict.detail.contains("POOL FAULT"), "{}", verdict.detail);
        assert!(
            verdict
                .detail
                .contains("node 2 still holds the swap second"),
            "{}",
            verdict.detail
        );
        // Both pools clean: the check holds. Nothing mined: it says there is nothing to check.
        reads.pools = vec![(1, vec![]), (2, vec![])];
        assert!(evaluate(&mut reads, &clean, &facts).unwrap().ok);
        reads.mined.clear();
        let verdict = evaluate(&mut reads, &clean, &facts).unwrap();
        assert!(!verdict.ok && verdict.detail.contains("neither named swap is in a block"));
    }
}
