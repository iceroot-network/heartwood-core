//! The run of the asset chains (`difftest ac-l2`, `make l2-batch-ac`): the L2H level of the asset
//! stage.
//!
//! A chain is made by the lockstep producer with the state machine leading, by slot, on a network
//! whose first milestone entry turns on the asset release for the milestones 1 to `ac` and enforces
//! finality. Its accounts are the `p<index>` roles of the key pool (`n1::ids::POOL_SEED`): the key of
//! the role `p3` is the pool's key 3, so the transactions the model signs from the pool belong to
//! the chain's own accounts, which the chain funds at height 2 as it funds any account.
//!
//! One chain is run twice by the same plan (the same seed, validators down and silent slots):
//!
//! 1. A pass with the funding only. Nothing in a block's slot, finalized height or pause depends on
//!    the transactions, so this pass gives the context each height of the second pass has.
//! 2. The pass with the mix. Each block from height 3 on carries one transaction, which the model
//!    builds when the block is made (a signature covers the genesis block's id, which a chain has
//!    only once it is made): the draw is steered by [`super::Mix`], applied by the model under the
//!    context of the first pass, and the bytes it built are the block's candidate. The leader judges
//!    the candidate with the production rules and leaves a refused one out with its code.
//!
//! The judge compares, for every height that carried a transaction, the verdict and code (the
//! model's answer against the leader's), the `assets` and `escrow` section hashes of the state
//! after the block and every non-ROOT balance of the chain's accounts, and requires on each chain
//! the per-type minimums of [`super::Tally::shortfalls`]. A transaction the production decoder
//! refuses is never placed in a block: its code is compared with the model's answer and it is
//! counted apart.
//!
//! Nothing is signed here but through the pool (`model::key_pool`), nothing is altered after
//! signing, and no byte of a block is edited.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;
use std::time::{Duration, Instant};

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, hex};
use heartwood_state::digest::ledger_sections;
use heartwood_state::machine::State;
use serde_json::{Value, json};

use super::{MIN_APPLIED, MIN_REFUSED, Mix, Tally, types_up_to};
use crate::ac_model::{POOL_SIZE, ask};
use crate::lockstep::entry_keys::EntryKeys;
use crate::lockstep::id::{self, Engine, StateEngine, chain_tx_rules};
use crate::lockstep::rust_led::RustLeader;
use crate::lockstep::slots::{Down, SlotPlan, SlotRun, run_slots};
use crate::model::key_pool::KeyPool;
use crate::model::python::{Model, default_dir};
use crate::n1::Res;
use crate::n1::ids::{self, POOL_SEED, SupplyAsk};
use crate::n1::scenario::{Intent, Kind, Verdict};
use crate::strategies::assets::FUNDING;
use crate::subjects::assets_apply::rules_of;

/// The rounds of a chain: the most a chain built without a network has, so that the blocks are many
/// enough for every type to be applied and refused its minimum, and for an escrow to open and close.
pub const ROUNDS: u32 = 5;

/// The funding of each account in the previous release's unit (the producer takes it times 10^10).
const FUNDING_PREVIOUS_UNIT: &str = "100000000000";

/// How many times a draw the model could not build, or the decoder refuses, is drawn again for one
/// block.
const REDRAWS: usize = 60;

/// What a run was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The milestone, 1 to 4.
    pub ac: u8,
    /// The seed of the draws.
    pub seed: u64,
    /// The number of chains.
    pub chains: u64,
}

/// The context of a block, as the first pass shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockContext {
    /// The block's height.
    pub height: u32,
    /// Its slot.
    pub slot: u32,
    /// The finalized height after its parent.
    pub finalized_height: u32,
    /// Whether the block is judged paused.
    pub paused: bool,
}

impl BlockContext {
    fn json(&self) -> Value {
        json!({
            "height": self.height,
            "slot": self.slot,
            "finalized_height": self.finalized_height,
            "paused": self.paused,
        })
    }
}

/// The contexts of the blocks of a chain by height, from the blocks of a run.
pub fn contexts_of(run: &SlotRun) -> Res<BTreeMap<u32, BlockContext>> {
    let mut out = BTreeMap::new();
    let mut parent_finalized = 0;
    for block in &run.blocks {
        let finality = block.finality.ok_or(
            "the chain's blocks carry no finality rules: the first entry must set finality.fieldsFrom and finality.rulesFrom",
        )?;
        out.insert(
            block.height,
            BlockContext {
                height: block.height,
                slot: block.slot,
                finalized_height: parent_finalized,
                paused: finality.paused,
            },
        );
        parent_finalized = finality.finalized;
    }
    Ok(out)
}

/// What the model said of one transaction placed in a block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelRecord {
    /// The kind of the transaction.
    pub kind: String,
    /// `None` accepted, `Some(code)` refused.
    pub verdict: Option<String>,
    /// The `assets` section hash after it.
    pub assets: String,
    /// The `escrow` section hash after it.
    pub escrow: String,
    /// Every non-ROOT balance after it: `address:asset` (hex) to the amount.
    pub balances: BTreeMap<String, String>,
    /// The context it was applied under.
    pub context: Option<BlockContext>,
}

/// What the node's state held after one block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeRecord {
    /// The `assets` section hash.
    pub assets: String,
    /// The `escrow` section hash.
    pub escrow: String,
    /// Every non-ROOT balance of the chain's accounts, in the form of [`ModelRecord::balances`].
    pub balances: BTreeMap<String, String>,
}

/// The node's record of `state`, for the accounts `watch`.
pub fn node_record(state: &State, watch: &[Address]) -> Res<NodeRecord> {
    let hashes = ledger_sections(state.ledger())
        .map_err(|e| format!("the ledger's sections: {e}"))?
        .hashes();
    let section = |at: usize| {
        hashes[at]
            .map(|hash| hex::encode(&hash))
            .unwrap_or_default()
    };
    let mut balances = BTreeMap::new();
    for address in watch {
        let Some(account) = state.ledger().account(address) else {
            continue;
        };
        for (asset, amount) in account.balances() {
            if asset.is_root() || amount.units() == 0 {
                continue;
            }
            balances.insert(
                format!(
                    "{}:{}",
                    hex::encode(address.as_bytes()),
                    hex::encode(asset.as_bytes())
                ),
                amount.units().to_string(),
            );
        }
    }
    Ok(NodeRecord {
        assets: section(3),
        escrow: section(4),
        balances,
    })
}

/// The differences between the model's record of a height and the node's, one text each: the
/// verdict with its code, the two section hashes and the balances.
pub fn compare_record(
    height: u32,
    model: &ModelRecord,
    verdict: &Verdict,
    node: Option<&NodeRecord>,
) -> Vec<String> {
    let mut out = Vec::new();
    let kind = &model.kind;
    let node_verdict = match verdict {
        Verdict::Accepted => None,
        Verdict::Refused(code) => Some(code.clone()),
        Verdict::Absent => Some("absent".to_owned()),
    };
    if model.verdict != node_verdict {
        out.push(format!(
            "height {height} ({kind}): the model says {}, the node says {}",
            describe(&model.verdict),
            describe(&node_verdict)
        ));
    }
    let Some(node) = node else {
        out.push(format!(
            "height {height} ({kind}): the node's state after the block was not read"
        ));
        return out;
    };
    if model.assets != node.assets {
        out.push(format!(
            "height {height} ({kind}): the assets section differs: model {}, node {}",
            short(&model.assets),
            short(&node.assets)
        ));
    }
    if model.escrow != node.escrow {
        out.push(format!(
            "height {height} ({kind}): the escrow section differs: model {}, node {}",
            short(&model.escrow),
            short(&node.escrow)
        ));
    }
    if model.balances != node.balances {
        let keys: Vec<&String> = (model.balances.keys())
            .chain(node.balances.keys())
            .filter(|key| model.balances.get(*key) != node.balances.get(*key))
            .collect();
        let first = keys.first().map_or("", |key| key.as_str());
        out.push(format!(
            "height {height} ({kind}): {} non-ROOT balances differ, the first {first}: model {}, node {}",
            keys.len(),
            model.balances.get(first).map_or("none", String::as_str),
            node.balances.get(first).map_or("none", String::as_str)
        ));
    }
    out
}

fn describe(verdict: &Option<String>) -> String {
    match verdict {
        None => "accepted".to_owned(),
        Some(code) => format!("refused {code}"),
    }
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

/// The structure of the chain `index` of the milestone `ac`: the validators down and the slots in which
/// nobody forges. Four structures, in turn: an honest chain, three validators down for a stretch, a stretch
/// of silent slots, and a chain whose first twenty-one forgers are stopped. For the milestones 1 and 2 the
/// stop lasts two rounds and pauses the chain (about 45 blocks are judged paused). For the milestones 3
/// and 4 it lasts half a round and does not: a paused chain finalizes too late for a hash lock opened before
/// the pause to expire in time for the refunds the minimums ask (the pause's own runs are the pause drills'
/// twins and the live drill).
pub fn structure(ac: u8, index: u64, rounds: u32) -> (Vec<Down>, Vec<(u32, u32)>) {
    let down = |count: u32, from: u32, to: u32| -> Vec<Down> {
        (1..=count)
            .map(|p| Down {
                validator: format!("v{p}"),
                from,
                to,
            })
            .collect()
    };
    let last = rounds * 53 - 2;
    match index % 4 {
        0 => (Vec::new(), Vec::new()),
        1 => (down(3, 1, 40), Vec::new()),
        2 => (Vec::new(), vec![(60, 75)]),
        _ if ac <= 2 => (down(21, 1, 105.min(last)), Vec::new()),
        _ => (down(21, 1, 26.min(last)), Vec::new()),
    }
}

/// The first entry's finality keys of a chain of the milestones 1 to `ac`.
pub fn entry_keys(ac: u8) -> Res<EntryKeys> {
    Ok(EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.stallAlertRounds=1".to_owned(),
        "1:finality.stallPauseRounds=2".to_owned(),
    ])?
    .with_assets(ac))
}

/// The engines of a chain: the state machine leads, a second one follows.
fn engines(keys: &EntryKeys) -> Vec<Box<dyn Engine>> {
    vec![
        Box::new(RustLeader::new(keys)),
        Box::new(StateEngine::by_slot_with(keys)),
    ]
}

/// The plan of a chain: the accounts `roles` funded, the validators down and the silent slots of
/// `structure`, and one raw intent with no bytes for each height from 3 to `last` (none when `last`
/// is below 3).
pub fn plan_of(
    name: &str,
    seed: &str,
    rounds: u32,
    roles: &[String],
    shape: &(Vec<Down>, Vec<(u32, u32)>),
    last: u32,
) -> SlotPlan {
    let sender = roles.first().cloned().unwrap_or_default();
    let intents = (3..=last)
        .enumerate()
        .map(|(index, at)| Intent {
            index,
            at,
            sender: sender.clone(),
            kind: Kind::Raw { bytes: Vec::new() },
            fee: None,
            fee_id: None,
            pq: Verdict::Absent,
            id: Verdict::Accepted,
            because: Vec::new(),
            sanctioned: None,
        })
        .collect();
    SlotPlan {
        name: name.to_owned(),
        seed: seed.to_owned(),
        rounds,
        accounts: roles.to_vec(),
        intents,
        funding: roles
            .iter()
            .map(|role| (role.clone(), FUNDING_PREVIOUS_UNIT.parse().unwrap_or(0)))
            .collect(),
        down: shape.0.clone(),
        silent: shape.1.clone(),
        twotips: Vec::new(),
        recoveries: Vec::new(),
    }
}

/// The model's side of a chain: the session, the key pool, the draws and what it answered.
struct ModelSide {
    ac: u8,
    model: Model,
    pool: Rc<KeyPool>,
    mix: Mix,
    accounts: Vec<String>,
    contexts: BTreeMap<u32, BlockContext>,
    records: BTreeMap<u32, ModelRecord>,
    heights_of_intents: BTreeMap<usize, u32>,
    started: bool,
    decoder_refused: u64,
    decoder_by_kind: BTreeMap<&'static str, u64>,
    codes: BTreeMap<String, u64>,
    unbuildable: u64,
    last_balances: BTreeMap<String, String>,
    decode_rules: heartwood_crypto::transactions::TxRules,
}

impl ModelSide {
    /// Tell the model the chain's genesis block, once, before the first transaction it builds.
    fn start(&mut self, genesis_hash: [u8; 32]) -> Res<()> {
        if self.started {
            return Ok(());
        }
        let mut asked = Vec::new();
        ask(
            &mut self.model,
            &self.pool,
            &json!({ "op": "setup", "steps": [{ "params": {
                "genesis_hash": hex::encode(&genesis_hash),
                "features": {
                    "assets": true,
                    "timeLocks": self.ac >= 2,
                    "htlc": self.ac >= 3,
                    "swaps": self.ac >= 4,
                },
            } }] }),
            &mut asked,
        )
        .map_err(|e| format!("the model's genesis hash: {e:?}"))?;
        self.started = true;
        Ok(())
    }

    /// The non-ROOT balances of every account in the model after a transaction.
    fn balances(&mut self, context: &BlockContext) -> Res<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut asked = Vec::new();
        for label in &self.accounts {
            let answer = ask(
                &mut self.model,
                &self.pool,
                &json!({
                    "op": "view", "view": "wallet", "id": label,
                    "slot": context.slot, "finalized_height": context.finalized_height,
                }),
                &mut asked,
            )
            .map_err(|e| format!("the model's wallet of {label}: {e:?}"))?;
            let view = &answer["view"];
            let address = view["address"].as_str().unwrap_or_default();
            for entry in view["balances"].as_array().into_iter().flatten() {
                let asset = entry["asset_id"].as_str().unwrap_or_default();
                let amount = entry["balance"].as_str().unwrap_or_default();
                if asset.bytes().all(|b| b == b'0') || amount == "0" {
                    continue;
                }
                out.insert(format!("{address}:{asset}"), amount.to_owned());
            }
        }
        Ok(out)
    }

    /// The transaction of the block at `height`: draws until the model builds one the production
    /// decoder takes, applies it in the model under the block's context and keeps the answer.
    fn supply(&mut self, ask_for: &SupplyAsk) -> Res<Vec<u8>> {
        self.start(ask_for.genesis_hash)?;
        let height = ask_for.height;
        let context = *self
            .contexts
            .get(&height)
            .ok_or_else(|| format!("the first pass shows no block at height {height}"))?;
        self.heights_of_intents.insert(ask_for.intent, height);
        for _ in 0..REDRAWS {
            self.mix
                .draws
                .steer_to(height - 1, context.slot.saturating_sub(1));
            self.mix.draws.finalized = context.finalized_height;
            let Some(mut draw) = self.mix.draw() else {
                return Err("the class has no strategy".into());
            };
            draw.context = context.json();
            let request = json!({
                "op": "apply",
                "transaction": draw.description,
                "context": draw.context,
            });
            let mut asked = Vec::new();
            let answer = ask(&mut self.model, &self.pool, &request, &mut asked)
                .map_err(|e| format!("height {height}: {e:?}"))?;
            let Some(bytes) = (answer["tx_hex"].as_str()).and_then(|text| hex::decode(text).ok())
            else {
                self.unbuildable += 1;
                continue;
            };
            let decoded = Transaction::<Operation>::decode(&bytes, &self.decode_rules);
            if let Err(error) = decoded {
                // The production decoder refuses it: the model must say the same, and it goes in no block.
                let code = error.code().to_owned();
                if answer["result"]["error"].as_str() != Some(code.as_str()) {
                    self.records.insert(
                        height,
                        ModelRecord {
                            kind: format!("{} (decoder)", draw.kind),
                            verdict: answer["result"]["error"].as_str().map(str::to_owned),
                            assets: "decoder".to_owned(),
                            ..ModelRecord::default()
                        },
                    );
                    return Err(format!(
                        "height {height} ({}): the decoder refuses with {code}, the model answers {}",
                        draw.kind, answer["result"]
                    ));
                }
                self.decoder_refused += 1;
                *self
                    .codes
                    .entry(format!("{}: {code} (decoder)", draw.kind))
                    .or_default() += 1;
                *self.decoder_by_kind.entry(draw.kind).or_default() += 1;
                self.mix.observe(&draw, &answer);
                continue;
            }
            let accepted = answer["result"]["ok"] == true;
            let verdict = if accepted {
                None
            } else {
                Some(
                    answer["result"]["error"]
                        .as_str()
                        .unwrap_or("no code")
                        .to_owned(),
                )
            };
            if let Some(code) = &verdict {
                *self
                    .codes
                    .entry(format!("{}: {code}", draw.kind))
                    .or_default() += 1;
            }
            let balances = if accepted {
                let balances = self.balances(&context)?;
                self.last_balances = balances.clone();
                balances
            } else {
                self.last_balances.clone()
            };
            self.records.insert(
                height,
                ModelRecord {
                    kind: draw.kind.to_owned(),
                    verdict,
                    assets: text(&answer["digest"]["sections"]["assets"]),
                    escrow: text(&answer["digest"]["sections"]["escrow"]),
                    balances,
                    context: Some(context),
                },
            );
            if std::env::var_os("AC_L2_TRACE").is_some() {
                let (open, refundable) = super::asset_ops::hash_locks(&self.mix);
                eprintln!(
                    "trace h{height} f{} {} {:?} locks {open}/{refundable}",
                    context.finalized_height, draw.kind, answer["result"]
                );
            }
            self.mix.observe(&draw, &answer);
            return Ok(bytes);
        }
        Err(format!(
            "height {height}: {REDRAWS} draws in a row were not built or were refused by the decoder"
        ))
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

/// What one chain showed.
#[derive(Debug, Clone, Default)]
pub struct ChainReport {
    /// The chain's name.
    pub name: String,
    /// The blocks above the genesis block.
    pub blocks: usize,
    /// The blocks judged paused.
    pub paused: usize,
    /// The finalized height after the last block.
    pub finalized: u32,
    /// The transactions placed in blocks (the leader judged each).
    pub transactions: usize,
    /// The drawn transactions the decoder refused (compared with the model, in no block).
    pub decoder_refused: u64,
    /// How often each refusal code came up, by `kind: code`.
    pub codes: BTreeMap<String, u64>,
    /// The same by kind.
    pub decoder_by_kind: BTreeMap<String, u64>,
    /// The draws the model could not build.
    pub unbuildable: u64,
    /// The counts per type, by the model's answers (equal to the node's when nothing differs).
    pub tally: Tally,
    /// The differences found, one text each.
    pub differences: Vec<String>,
    /// What the chain lacks of the per-type minimums.
    pub shortfalls: Vec<String>,
    /// How long it took.
    pub elapsed: Duration,
}

impl ChainReport {
    /// Whether the chain passed: it carried transactions, nothing differed and the minimums hold.
    pub fn passed(&self) -> bool {
        self.transactions > 0 && self.differences.is_empty() && self.shortfalls.is_empty()
    }
}

/// Make and judge the chain `index` of the run.
pub fn one_chain(opts: &Options, index: u64) -> Res<ChainReport> {
    one_chain_made(opts, index).map(|(report, _)| report)
}

/// Make and judge the chain `index` of the run, and answer the chain made with the report: the
/// producer of the crash chains writes it to a corpus.
pub fn one_chain_made(opts: &Options, index: u64) -> Res<(ChainReport, SlotRun)> {
    let started = Instant::now();
    let rounds = ROUNDS;
    let name = format!("ac{}-{}-{index}", opts.ac, opts.seed);
    let seed = format!("{POOL_SEED}{name}");
    let keys = entry_keys(opts.ac)?;
    let mut mix = Mix::new(opts.seed, opts.ac, index);
    // A chain's account has made no transaction: its first is nonce 1, which carries its key.
    for nonce in mix.draws.nonces.values_mut() {
        *nonce = 1;
    }
    let accounts: Vec<String> = mix.draws.accounts.clone();

    // The model: a fresh world with the pool on, the accounts funded; the pool index each took.
    let mut model = Model::start(&default_dir()).map_err(|e| e.to_string())?;
    let pool = Rc::new(KeyPool::new(POOL_SIZE));
    let mut asked = Vec::new();
    for request in [
        json!({ "op": "reset" }),
        json!({ "op": "pool", "size": POOL_SIZE }),
    ] {
        ask(&mut model, &pool, &request, &mut asked).map_err(|e| format!("{e:?}"))?;
    }
    let mut roles = Vec::new();
    for label in &accounts {
        asked.clear();
        ask(
            &mut model,
            &pool,
            &json!({ "op": "setup", "steps": [{ "fund": { "account": label, "amount": FUNDING } }] }),
            &mut asked,
        )
        .map_err(|e| format!("{e:?}"))?;
        let at = asked
            .first()
            .ok_or_else(|| format!("the model took no key for {label}"))?;
        roles.push(format!("p{at}"));
    }
    let shape = structure(opts.ac, index, rounds);

    // The first pass: the contexts.
    let first = {
        let plan = plan_of(&name, &seed, rounds, &roles, &shape, 0);
        let mut engines = engines(&keys);
        run_slots(&mut engines, &plan).map_err(|e| format!("{name}, first pass: {e}"))?
    };
    let contexts = contexts_of(&first)?;
    let last = first.tip();

    // Every account of the chain: the address of the pool key, which the model's own address must equal.
    let mut watch = Vec::new();
    for (label, role) in accounts.iter().zip(&roles) {
        let at: usize = role[1..].parse().map_err(|_| "a role".to_owned())?;
        let address = Address::from_public_key(&pool.key(at)?);
        let answer = ask(
            &mut model,
            &pool,
            &json!({ "op": "view", "view": "wallet", "id": label }),
            &mut asked,
        )
        .map_err(|e| format!("{e:?}"))?;
        if answer["view"]["address"].as_str() != Some(hex::encode(address.as_bytes()).as_str()) {
            return Err(format!(
                "{name}: the model's address of {label} is not the address of pool key {at}"
            ));
        }
        watch.push(address);
    }

    // The second pass, with the mix.
    let rules = rules_of(None).map_err(|e| format!("the rules of the asset release: {e:?}"))?;
    let side = Rc::new(RefCell::new(ModelSide {
        ac: opts.ac,
        model,
        pool: Rc::clone(&pool),
        mix,
        accounts,
        contexts: contexts.clone(),
        records: BTreeMap::new(),
        heights_of_intents: BTreeMap::new(),
        started: false,
        decoder_refused: 0,
        decoder_by_kind: BTreeMap::new(),
        codes: BTreeMap::new(),
        unbuildable: 0,
        last_balances: BTreeMap::new(),
        decode_rules: chain_tx_rules(rules.milestones.at(1)),
    }));
    let nodes: Rc<RefCell<BTreeMap<u32, NodeRecord>>> = Rc::default();
    let supplier = Rc::clone(&side);
    ids::set_supplier(Some(Box::new(move |ask_for| {
        supplier.borrow_mut().supply(ask_for)
    })));
    let recorder = Rc::clone(&nodes);
    id::set_observer(Some(Box::new(move |height, state| {
        let record = node_record(state, &watch)?;
        recorder.borrow_mut().insert(height, record);
        Ok(())
    })));
    let made = {
        let plan = plan_of(&name, &seed, rounds, &roles, &shape, last);
        let mut engines = engines(&keys);
        run_slots(&mut engines, &plan)
    };
    ids::set_supplier(None);
    id::set_observer(None);
    let made = made.map_err(|e| format!("{name}: {e}"));
    let side = match Rc::try_unwrap(side) {
        Ok(cell) => cell.into_inner(),
        Err(_) => return Err("the model's side is still held".into()),
    };
    let ModelSide {
        model,
        records,
        heights_of_intents,
        decoder_refused,
        decoder_by_kind,
        codes,
        unbuildable,
        mix,
        ..
    } = side;
    model.stop();
    let made = made?;

    // The judge.
    let mut report = ChainReport {
        name: name.clone(),
        blocks: made.blocks.len(),
        paused: made
            .blocks
            .iter()
            .filter(|b| b.finality.is_some_and(|f| f.paused))
            .count(),
        finalized: made
            .blocks
            .last()
            .and_then(|b| b.finality)
            .map_or(0, |f| f.finalized),
        decoder_refused,
        decoder_by_kind: decoder_by_kind
            .into_iter()
            .map(|(k, n)| (k.to_owned(), n))
            .collect(),
        codes,
        unbuildable,
        tally: mix.tally.clone(),
        elapsed: Duration::ZERO,
        ..ChainReport::default()
    };
    let nodes = nodes.borrow();
    let mut seen = 0;
    for outcome in &made.outcomes {
        let Some(height) = heights_of_intents.get(&outcome.intent).copied() else {
            report.differences.push(format!(
                "intent {} (height {}) was never supplied",
                outcome.intent, outcome.height
            ));
            continue;
        };
        seen += 1;
        let Some(model_record) = records.get(&height) else {
            report
                .differences
                .push(format!("height {height}: the model has no record"));
            continue;
        };
        if let Some(model_context) = model_record.context {
            let block = made.blocks.iter().find(|b| b.height == height);
            let node_paused = block.and_then(|b| b.finality).map(|f| f.paused);
            if block.map(|b| b.slot) != Some(model_context.slot)
                || node_paused != Some(model_context.paused)
            {
                report.differences.push(format!(
                    "height {height}: the chain's block stands in another slot or pause than the first pass showed ({model_context:?})"
                ));
            }
        }
        report.differences.extend(compare_record(
            height,
            model_record,
            &outcome.verdict,
            nodes.get(&height),
        ));
    }
    report.transactions = seen;
    report.shortfalls = report.tally.shortfalls(opts.ac);
    report.elapsed = started.elapsed();
    Ok((report, made))
}

/// The run of the options: every chain, the report of each.
pub fn run(opts: &Options) -> Res<Vec<ChainReport>> {
    let mut out = Vec::new();
    for index in 0..opts.chains {
        let report = one_chain(opts, index)?;
        println!("{}", render_chain(opts.ac, &report));
        out.push(report);
    }
    Ok(out)
}

/// A chain's report as text: one line, then the counts and the differences.
pub fn render_chain(ac: u8, report: &ChainReport) -> String {
    let mut out = format!(
        "ac-l2 chain {}: {} blocks ({} paused), {} transactions in blocks, {} refusals by the decoder (counted as refusals of their type, in no block), {} differences, {} shortfalls, {:.0} s",
        report.name,
        report.blocks,
        report.paused,
        report.transactions,
        report.decoder_refused,
        report.differences.len(),
        report.shortfalls.len(),
        report.elapsed.as_secs_f64()
    );
    let _ = write!(out, " (finalized {} at the tip)", report.finalized);
    out.push('\n');
    out.push_str(&report.tally.render(ac));
    if !report.decoder_by_kind.is_empty() {
        let by_kind: Vec<String> = (report.decoder_by_kind.iter())
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect();
        let _ = writeln!(
            out,
            "  of the refusals, by the decoder: {}",
            by_kind.join(", ")
        );
    }
    if std::env::var_os("AC_L2_CODES").is_some() {
        for (code, count) in &report.codes {
            let _ = writeln!(out, "  refusal {code}: {count}");
        }
    }
    for text in report.differences.iter().take(10) {
        let _ = writeln!(out, "DIFFERENCE {}: {text}", report.name);
    }
    for text in &report.shortfalls {
        let _ = writeln!(out, "SHORT {}: {text}", report.name);
    }
    out
}

/// The summary of a run and whether it passed: every chain passed and there was at least one.
pub fn summary(ac: u8, reports: &[ChainReport]) -> (String, bool) {
    let passed = !reports.is_empty() && reports.iter().all(ChainReport::passed);
    let text = format!(
        "ac-l2: milestone {ac}: {} chains, {} passed, {} transactions in blocks, {} differences, {} chains short of the minimums ({} applied and {} refused of each of {} types)\n{}",
        reports.len(),
        reports.iter().filter(|r| r.passed()).count(),
        reports.iter().map(|r| r.transactions).sum::<usize>(),
        reports.iter().map(|r| r.differences.len()).sum::<usize>(),
        reports.iter().filter(|r| !r.shortfalls.is_empty()).count(),
        MIN_APPLIED,
        MIN_REFUSED,
        types_up_to(ac).len(),
        if passed {
            "PASS: ac-l2\n"
        } else {
            "FAILED: ac-l2\n"
        }
    );
    (text, passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_seed_of_the_identity_is_the_pool_s_own_and_the_roles_hold_the_pool_keys() {
        let pool = KeyPool::new(8);
        let mut identity = ids::Identity::new(&format!("{POOL_SEED}t")).unwrap();
        for index in [0_usize, 3, 7] {
            let role = format!("p{index}");
            assert_eq!(
                identity.public(&format!("{role}/account/0")),
                pool.key(index).unwrap(),
                "{role}"
            );
            assert_eq!(
                identity.address(&role),
                Address::from_public_key(&pool.key(index).unwrap())
            );
        }
        // A role that is not a pool role, and a scenario that is not a pool scenario, keep their own keys.
        let own = identity.public("a1/account/0");
        assert_ne!(own, pool.key(1).unwrap());
        let mut plain = ids::Identity::new("plain").unwrap();
        assert_ne!(plain.public("p3/account/0"), pool.key(3).unwrap());
    }

    #[test]
    fn the_four_structures_are_an_honest_chain_validators_down_silent_slots_and_a_stop() {
        assert_eq!(structure(1, 0, 5), (Vec::new(), Vec::new()));
        assert_eq!(structure(1, 1, 5).0.len(), 3);
        assert_eq!(structure(1, 2, 5).1, vec![(60, 75)]);
        // The stop is two rounds for the milestones 1 and 2 and half a round after.
        let (down, silent) = structure(2, 3, 5);
        assert_eq!((down.len(), down[0].to), (21, 105));
        assert!(silent.is_empty());
        assert_eq!(structure(3, 7, 5).0[0].to, 26);
        // Every structure passes the plan's own check.
        for ac in 1..=4 {
            for index in 0..4 {
                let roles = vec!["p0".to_owned()];
                plan_of(
                    "t",
                    &format!("{POOL_SEED}t"),
                    ROUNDS,
                    &roles,
                    &structure(ac, index, ROUNDS),
                    10,
                )
                .check()
                .unwrap();
            }
        }
    }

    #[test]
    fn the_plan_has_one_supplied_intent_for_each_height_from_three_and_funds_every_role() {
        let roles = vec!["p0".to_owned(), "p1".to_owned()];
        let plan = plan_of("t", "s", 3, &roles, &(Vec::new(), Vec::new()), 6);
        assert_eq!(plan.intents.len(), 4);
        assert_eq!(plan.intents[0].at, 3);
        assert!(matches!(&plan.intents[3].kind, Kind::Raw { bytes } if bytes.is_empty()));
        assert_eq!(plan.funding.len(), 2);
        assert_eq!(
            plan_of("t", "s", 3, &roles, &(Vec::new(), Vec::new()), 2)
                .intents
                .len(),
            0
        );
    }

    #[test]
    fn a_height_is_compared_on_the_verdict_with_its_code_the_two_sections_and_the_balances() {
        let model = ModelRecord {
            kind: "swap".into(),
            verdict: Some("paused".into()),
            assets: "aa".into(),
            escrow: "ee".into(),
            balances: BTreeMap::from([("x:1".to_owned(), "5".to_owned())]),
            context: None,
        };
        let node = NodeRecord {
            assets: "aa".into(),
            escrow: "ee".into(),
            balances: model.balances.clone(),
        };
        let paused = Verdict::Refused("paused".into());
        assert!(compare_record(9, &model, &paused, Some(&node)).is_empty());
        assert_eq!(
            compare_record(9, &model, &Verdict::Accepted, Some(&node)).len(),
            1
        );
        assert_eq!(
            compare_record(
                9,
                &model,
                &Verdict::Refused("bad_nonce".into()),
                Some(&node)
            )
            .len(),
            1
        );
        let mut other = node.clone();
        other.assets = "bb".into();
        other.escrow = "ff".into();
        other.balances.insert("x:1".into(), "6".into());
        assert_eq!(compare_record(9, &model, &paused, Some(&other)).len(), 3);
        assert_eq!(compare_record(9, &model, &paused, None).len(), 1);
    }

    #[test]
    fn a_run_passes_only_with_a_chain_that_carried_transactions_and_met_every_minimum() {
        let mut report = ChainReport {
            transactions: 80,
            ..ChainReport::default()
        };
        assert!(report.passed());
        report.shortfalls.push("x".into());
        assert!(!report.passed());
        assert!(!summary(1, &[]).1);
        assert!(
            summary(
                1,
                &[ChainReport {
                    transactions: 1,
                    ..ChainReport::default()
                }]
            )
            .1
        );
        assert!(summary(1, &[report]).0.contains("FAILED: ac-l2"));
    }
}
