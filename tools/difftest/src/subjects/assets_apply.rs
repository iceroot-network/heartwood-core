//! `apply`: one stored transaction of a rule record judged by the production rules, on the state
//! its setup builds and with the record's context given to the rules as written.
//!
//! This is the context-injection entry point ([`apply_injected`]). It builds the ledger from the
//! setup ([`super::assets_world`]), writes the record's `height`, `slot`, `finalized_height` and
//! pause into the context of the rules, decodes the stored bytes with the production decoder under
//! the record's parameters and calls the production `apply_transaction`. There is no block, no
//! header and no processor, so a context no chain can produce (a finalized height at or above the
//! height) is judged here and nowhere else.
//!
//! The bytes are the stored ones (`tx_hex` of the record, `transactions_hex` of its setup), decoded
//! from hexadecimal and passed on unedited. Nothing here builds a transaction or writes a
//! signature.
//!
//! The parameters are a milestone file loaded by the production loader ([`rules_of`]): the first
//! entry the network generator writes for a development chain, with the values the vectors'
//! README names as the defaults of its network and the record's own values in their place.
//!
//! Three parts of the answer have no production function to ask yet, and the function that stands
//! in each place answers "not implemented": the fee settlement of a block whose producer is not a
//! validator ([`settle`]), the ids a transaction opened, closed and created ([`asset_effects`]) and
//! the section hashes of a ledger ([`super::assets_world::sections`]). The tokens of
//! `ac_vectors::have` keep every rule record away from this module until they exist.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use heartwood_crypto::assets::fees::{AssetFeeKey, addon_bytes_for, root_to_base_units};
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, ChainIdentity, Hrp, SigningContext, SigningScope, hex,
};
use heartwood_state::block_state::apply_payout_effects;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::finality::stall::Pause;
use heartwood_state::milestone_values::params_of_round;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::transaction::apply_transaction;
use heartwood_transactions::pool_query::tx_rules;
use serde_json::{Map, Value, json};

use super::assets::Ctx;
use super::assets_world::{Keys, SECTIONS, Step, World, combined, sections};
use super::{Outcome, SubjectError, Verdict, bytes, failed, output, text};

/// Why an answer leaves out the unsigned bytes: a transaction the decoder itself refuses is read
/// by no code that could write them. The runner counts such a record apart, as held back, because
/// the comparison that matters (the verdict, the code, the digest) is made.
pub const DECODER_REFUSAL: &str = "the unsigned bytes of a transaction the decoder refuses";

/// The chain id of the records' network.
pub const CHAIN_ID: u64 = 27_668;

/// The validators of the default network: any count the loader takes; no rule record reads it.
const DEFAULT_VALIDATORS: u8 = 4;

/// The base rate of the default network, in base units per fee unit.
const MIN_FEE: u128 = 31_250_000_000_000;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The genesis hash of the records' network: the bytes 0 to 31.
pub fn genesis_hash() -> [u8; 32] {
    let mut hash = [0_u8; 32];
    for (byte, value) in hash.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    hash
}

/// The chain and signing context of the records' network.
pub fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: CHAIN_ID,
            genesis_hash: genesis_hash(),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// The first entry of a milestone file as the production network generator writes it for a
/// development chain with `active_validators` seats, by slot or by height, without the donation
/// recipients (the model's network has none, so a block's whole reward is its producer's).
pub fn first_entry(active_validators: u8, rounds_by_slot: bool) -> Outcome<Map<String, Value>> {
    let seeds = DevnetSeeds::parse(heartwood_cli::network::DEVNET_SEEDS)
        .map_err(|e| failed(format!("the development seed fixture: {e}")))?;
    let text =
        devnet::milestones_json_with(&seeds, Hrp::Tice, active_validators, None, rounds_by_slot)
            .map_err(|e| failed(format!("the development milestones: {e}")))?;
    let file: Value = serde_json::from_str(&text)
        .map_err(|e| failed(format!("the development milestones: {e}")))?;
    let mut entry = (file["milestones"][0].as_object().cloned())
        .ok_or_else(|| failed("the development milestones have no first entry"))?;
    entry.remove("donations");
    Ok(entry)
}

/// A number of a record's parameters: a JSON number or a decimal string.
fn value_of(value: &Value) -> Outcome<u128> {
    match value {
        Value::String(text) => text.parse().map_err(|_| failed("a parameter is no number")),
        other => (other.as_u64().map(u128::from)).ok_or_else(|| failed("a parameter is no number")),
    }
}

/// The text of the milestone file of the records' network: one entry at height 1 with the three
/// finality switches, the four switches of the asset release, the defaults the vectors' README
/// names, the release's surcharges at the base rate, and the values of `overrides` (a record's
/// `params_for_transaction`) in their place.
pub fn rule_file(overrides: Option<&Value>) -> Outcome<String> {
    let named = |key: &str| overrides.and_then(|values| values.get(key));
    let number = |key: &str, default: u128| named(key).map_or(Ok(default), value_of);
    let switch = |name: &str| {
        named("features")
            .and_then(|features| features.get(name))
            .and_then(Value::as_bool)
            .unwrap_or(true)
    };
    let min_fee = number("min_fee", MIN_FEE)?;
    let mut entry = first_entry(DEFAULT_VALIDATORS, true)?;
    for key in ["finality.fieldsFrom", "finality.rulesFrom"] {
        entry.insert(key.to_owned(), json!(true));
    }
    for (key, name) in [
        ("seedbed.assets", "assets"),
        ("seedbed.timeLocks", "timeLocks"),
        ("seedbed.htlc", "htlc"),
        ("seedbed.swaps", "swaps"),
    ] {
        entry.insert(key.to_owned(), json!(switch(name)));
    }
    let small = |key: &str, default: u128| -> Outcome<Value> {
        let value = u64::try_from(number(key, default)?).map_err(|_| failed("a parameter"))?;
        Ok(json!(value))
    };
    entry.insert(
        "timeLocks.maxEntries".to_owned(),
        small("max_entries", 256)?,
    );
    entry.insert(
        "timeLocks.minEntryWholeUnits".to_owned(),
        small("min_entry_whole_units", 1)?,
    );
    entry.insert(
        "htlc.minLockBlocks".to_owned(),
        small("min_lock_blocks", 10)?,
    );
    entry.insert("dynamicFees.minFee".to_owned(), json!(min_fee.to_string()));
    entry.insert(
        "dynamicFees.witnessAllowance".to_owned(),
        json!({ "ml-dsa-65": small("witness_allowance", 3_000)? }),
    );
    entry.insert(
        "feeBasisPoints".to_owned(),
        small("fee_basis_points", 9_000)?,
    );
    entry.insert("burn.minimumAmount".to_owned(), json!("20000000000000000"));
    entry.insert("block.maxTransactionBytes".to_owned(), json!(32_768));
    entry.insert("multisig.maxKeys".to_owned(), json!(5));
    let mut surcharges = (entry.get("dynamicFees.addonBytes"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for key in AssetFeeKey::ALL {
        let surcharge = root_to_base_units(key.release_surcharge_root())
            .ok_or_else(|| failed("a surcharge above 128 bits"))?;
        let bytes = addon_bytes_for(surcharge, min_fee)
            .map_err(|e| failed(format!("the surcharge {}: {}", key.name(), e.code())))?;
        surcharges.insert(key.name().to_owned(), json!(bytes));
    }
    entry.insert(
        "dynamicFees.addonBytes".to_owned(),
        Value::Object(surcharges),
    );
    Ok(json!({ "milestones": [entry] }).to_string())
}

/// The parameters of a record: the loaded file, and the switches the decoder reads when the
/// record names a combination of them that no file can hold.
#[derive(Debug)]
pub struct Rules {
    /// The loaded milestone file.
    pub milestones: Milestones,
    /// The decoder's switches, when they are not the file's.
    pub decoder: Option<SeedbedFeatures>,
}

/// The parameters of a record with the overrides `overrides`, loaded by the production loader.
///
/// A record may name switches that the loader refuses together (a later feature on with the one
/// it depends on off): the model takes them as given. The file is then loaded with every switch
/// on and the named switches are given to the decoder alone, which is where a switch that is off
/// refuses a transaction.
pub fn rules_of(overrides: Option<&Value>) -> Outcome<Rules> {
    let load = |text: &str| Milestones::load_seedbed(text, Hrp::Tice, CHAIN_ID);
    let fault = |e: heartwood_crypto::errors::ConfigError| {
        failed(format!(
            "the record's milestone file does not load: {}",
            e.code()
        ))
    };
    let features = overrides.and_then(|values| values.get("features"));
    match (load(&rule_file(overrides)?), features) {
        (Ok(milestones), _) => Ok(Rules {
            milestones,
            decoder: None,
        }),
        (Err(error), None) => Err(fault(error)),
        (Err(_), Some(features)) => {
            let mut rest = overrides.cloned().unwrap_or(Value::Null);
            if let Some(map) = rest.as_object_mut() {
                map.remove("features");
            }
            let on = |name: &str| features[name].as_bool().unwrap_or(true);
            Ok(Rules {
                milestones: load(&rule_file(Some(&rest))?).map_err(fault)?,
                decoder: Some(SeedbedFeatures {
                    assets: on("assets"),
                    time_locks: on("timeLocks"),
                    htlc: on("htlc"),
                    swaps: on("swaps"),
                }),
            })
        }
    }
}

/// The context of a block, or of the one-transaction block of an `apply` record.
#[derive(Debug, Clone, Copy)]
pub struct BlockAt {
    /// The height.
    pub height: u32,
    /// The slot.
    pub slot: u32,
    /// The finalized height as of the parent, as the record states it.
    pub finalized_height: u32,
    /// Whether the block is paused.
    pub paused: bool,
    /// The block reward, issued to the producer.
    pub reward: Amount,
    /// The producer's account.
    pub producer: Address,
}

/// The context `context` states: a record's `context`, a block of a `replay` record or the `block`
/// of a setup step, with the README's defaults (height 10, the slot equal to the height, finalized
/// height 0, no pause, reward 0, the producer `forger`).
pub fn block_at(world: &mut World<'_>, context: &Value) -> Outcome<BlockAt> {
    let small = |key: &str, default: u32| -> Outcome<u32> {
        match context.get(key) {
            None => Ok(default),
            Some(value) => (value.as_u64().and_then(|n| u32::try_from(n).ok()))
                .ok_or_else(|| failed(format!("{key} is not a 32-bit number"))),
        }
    };
    let height = small("height", 10)?;
    let reward = match context.get("reward") {
        None => 0,
        Some(value) => value_of(value)?,
    };
    let producer = context.get("producer").and_then(Value::as_str);
    Ok(BlockAt {
        height,
        slot: small("slot", height)?,
        finalized_height: small("finalized_height", 0)?,
        paused: context["paused"] == true,
        reward: Amount::new(reward),
        producer: world.name_producer(producer.unwrap_or("forger"))?,
    })
}

/// The signature verifier's self-test, run once per process before the first verdict.
fn verifier() -> Outcome<()> {
    static DONE: OnceLock<Result<(), String>> = OnceLock::new();
    DONE.get_or_init(|| {
        selftest::run()
            .map(|_| ())
            .map_err(|e| format!("the signature verifier's self-test failed: {e:?}"))
    })
    .clone()
    .map_err(failed)
}

/// How the production rules judged a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Accepted and applied.
    Accepted {
        /// The transaction id.
        txid: String,
        /// The fee the transaction names.
        fee: Amount,
        /// The unsigned bytes the decoder read.
        unsigned: Vec<u8>,
    },
    /// Refused with the stable code, by the decoder or by the rules; the ledger is unchanged.
    Refused {
        /// The stable code.
        code: String,
        /// The unsigned bytes the decoder read: present when the rules refused a transaction the
        /// decoder accepted, absent when the decoder itself refused (no code reads them then).
        unsigned: Option<Vec<u8>>,
    },
}

/// Decode the stored bytes `stored` under the parameters `params` (with the decoder's switches
/// `decoder` when a record names its own) and judge and apply the transaction to `ledger` with the
/// context of `at`, by the production decoder and the production `apply_transaction`.
///
/// An answer of the rules that has no stable code (an invariant error, a signature the verifier
/// could not judge) is a fault of the run: it is never a refusal and never a pass.
pub fn judge(
    ledger: &mut Ledger,
    params: &Params,
    decoder: Option<SeedbedFeatures>,
    at: &BlockAt,
    stored: &[u8],
) -> Outcome<Judged> {
    verifier()?;
    let mut rules = tx_rules(params);
    // The block at height 1 is the genesis block: its transactions are read under its own rules.
    if at.height == 1 {
        rules = rules.for_genesis();
    }
    if let Some(switches) = decoder {
        rules.seedbed = switches;
    }
    let transaction = match Transaction::<Operation>::decode(stored, &rules) {
        Ok(transaction) => transaction,
        Err(error) => {
            return Ok(Judged::Refused {
                code: error.code().to_owned(),
                unsigned: None,
            });
        }
    };
    let scope = scope();
    let ctx = ApplyContext {
        height: at.height,
        params,
        scope: &scope,
        policy: &POLICY,
        slot: at.slot,
        finalized_height: Some(at.finalized_height),
    };
    let pause = if at.paused {
        Pause::Paused
    } else {
        Pause::Free
    };
    ledger.begin_scope();
    let result = apply_transaction(&ctx, ledger, &transaction, pause);
    let log = ledger.end_scope();
    match result {
        Ok(()) => Ok(Judged::Accepted {
            txid: transaction.id().to_hex(),
            fee: Amount::new(transaction.unsigned().fee),
            unsigned: transaction.unsigned_bytes().to_vec(),
        }),
        Err(error) => {
            (ledger.restore(&log)).map_err(|e| {
                failed(format!(
                    "a refused transaction could not be taken back: {e}"
                ))
            })?;
            match error.code() {
                Some(code) => Ok(Judged::Refused {
                    code: code.to_owned(),
                    unsigned: Some(transaction.unsigned_bytes().to_vec()),
                }),
                None => Err(failed(format!(
                    "the rules gave no verdict with a stable code: {error}"
                ))),
            }
        }
    }
}

/// The settlement of a block: the burned part of its fees leaves ROOT's supply, and the reward
/// and the rest of the fees are paid to the producer.
///
/// The production payout (`heartwood_state::block_state::apply_payout`) also counts the block in
/// the producer's validator record and refuses a producer that is no validator, and the producer
/// of a record is a plain account. This calls `apply_payout_effects`, the payout's credits and
/// counters without that counter, which `apply_payout` itself calls first, so the order of the
/// effects is written once, in the node.
pub fn settle(ledger: &mut Ledger, params: &Params, at: &BlockAt, fees: &[Amount]) -> Outcome<()> {
    let state = |e: heartwood_state::StateError| failed(format!("the settlement of a block: {e}"));
    let basis_points = params
        .fee_basis_points
        .ok_or_else(|| failed("the milestone file has no feeBasisPoints"))?;
    // The records' network has no donation recipients (the first entry is written without them).
    let rules = EconomicsRules::new(basis_points, Vec::new()).map_err(state)?;
    let economics = block_economics(&rules, at.producer, at.reward, fees).map_err(state)?;
    apply_payout_effects(ledger, &economics).map_err(state)
}

/// The ids of the escrow entries opened and closed and of the assets created between two states,
/// each list in ascending order, as 64 hexadecimal digits.
pub fn asset_effects(before: &Ledger, after: &Ledger) -> Outcome<[Vec<String>; 3]> {
    let escrow = |ledger: &Ledger| -> BTreeSet<String> {
        (ledger.escrow().into_iter())
            .flat_map(|escrow| escrow.iter())
            .map(|(id, _)| hex::encode(id.as_bytes()))
            .collect()
    };
    let assets = |ledger: &Ledger| -> BTreeSet<String> {
        (ledger.assets().into_iter())
            .flat_map(|registry| registry.iter())
            .map(|(id, _)| id.to_hex())
            .collect()
    };
    let (open_before, open_after) = (escrow(before), escrow(after));
    let opened = open_after.difference(&open_before).cloned().collect();
    let closed = open_before.difference(&open_after).cloned().collect();
    let created = (assets(after).difference(&assets(before)))
        .cloned()
        .collect();
    Ok([opened, closed, created])
}

/// Apply the stored transactions of a block that must all be accepted (a block of a setup), settle
/// it and move the state's height.
pub fn accepted_block(
    world: &mut World<'_>,
    params: &Params,
    at: &BlockAt,
    transactions: &[Vec<u8>],
) -> Outcome<()> {
    let mut fees = Vec::new();
    for stored in transactions {
        match judge(&mut world.ledger, params, None, at, stored)? {
            Judged::Accepted { fee, .. } => fees.push(fee),
            Judged::Refused { code, .. } => {
                return Err(failed(format!(
                    "a transaction of the setup's block at height {} is refused: {code}",
                    at.height
                )));
            }
        }
    }
    settle(&mut world.ledger, params, at, &fees)?;
    world.height = at.height;
    Ok(())
}

/// The world of the setup `setup`: its steps applied in order, the blocks from the stored bytes
/// under the default parameters `defaults`.
pub fn world_of<'a>(
    setup: &Value,
    keys: &'a dyn Keys,
    defaults: &Milestones,
) -> Outcome<World<'a>> {
    let mut world = World::new(keys)?;
    let mut stored = (setup["transactions_hex"].as_array().into_iter().flatten())
        .map(|text| text.as_str().and_then(|text| hex::decode(text).ok()));
    for step in (setup["steps"].as_array()).ok_or_else(|| failed("a setup has no steps"))? {
        let Step::Block(block) = world.step(step)? else {
            continue;
        };
        let count = block["txs"].as_array().map_or(0, Vec::len);
        let mut transactions = Vec::with_capacity(count);
        for _ in 0..count {
            let bytes = (stored.next().flatten())
                .ok_or_else(|| failed("a setup holds fewer stored transactions than its blocks"))?;
            transactions.push(bytes);
        }
        let at = block_at(&mut world, block)?;
        // The first entry is the only one: the values of the round opened at height 1.
        accepted_block(&mut world, params_of_round(defaults, 1), &at, &transactions)?;
    }
    if stored.next().is_some() {
        return Err(failed(
            "a setup holds more stored transactions than its blocks",
        ));
    }
    Ok(world)
}

/// The digest of the world in the record's form: the section hashes by name and the combined
/// hash at the state's height, with every switch on.
pub fn digest_of(world: &World<'_>) -> Outcome<Value> {
    digest_for(
        world,
        &SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
    )
}

/// The digest of the world under the switches `features`: the `assets` section is part of it when
/// `seedbed.assets` is on and the `escrow` section when `seedbed.timeLocks` is, as the model's
/// digest has them.
pub fn digest_for(world: &World<'_>, features: &SeedbedFeatures) -> Outcome<Value> {
    let mut hashes = sections(&world.ledger)?;
    if !features.assets {
        hashes[3] = None;
    }
    if !features.time_locks {
        hashes[4] = None;
    }
    let named: Map<String, Value> = (SECTIONS.iter().zip(&hashes))
        .filter_map(|(name, hash)| Some(((*name).to_owned(), json!(hex::encode(&(*hash)?)))))
        .collect();
    Ok(json!({
        "combined": hex::encode(&combined(world.height, &hashes)),
        "sections": named,
    }))
}

/// The world of a record's setup, after the check that it has the digest the setup states.
pub fn checked_world<'a>(
    input: &Value,
    setups: &BTreeMap<String, Value>,
    keys: &'a dyn Keys,
    defaults: &Milestones,
) -> Outcome<World<'a>> {
    let id = text(input, "setup")?;
    let setup = (setups.get(id)).ok_or_else(|| failed(format!("no setup {id}")))?;
    let world = world_of(setup, keys, defaults)?;
    if digest_of(&world)? != setup["digest"] {
        return Err(failed(format!(
            "the state of setup {id} has another digest than the setup states"
        )));
    }
    Ok(world)
}

/// The balance changes between two ledgers by account label (or address) and asset, the account
/// `left_out` (the block's producer) not listed: `+n` or `-n` in base units.
fn balance_changes(world: &World<'_>, before: &Ledger, left_out: &Address) -> Value {
    let mut changes: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut note = |address: &Address, asset: String, text: String| {
        (changes.entry(world.print(address)).or_default()).insert(asset, json!(text));
    };
    let after = &world.ledger;
    for (address, account) in after.accounts().iter().filter(|(a, _)| *a != left_out) {
        for (asset, amount) in account.balances() {
            let old = before
                .account(address)
                .map_or(0, |a| a.balance(*asset).units());
            match amount.units().cmp(&old) {
                std::cmp::Ordering::Greater => {
                    note(
                        address,
                        asset.to_hex(),
                        format!("+{}", amount.units() - old),
                    );
                }
                std::cmp::Ordering::Less => {
                    note(
                        address,
                        asset.to_hex(),
                        format!("-{}", old - amount.units()),
                    );
                }
                std::cmp::Ordering::Equal => {}
            }
        }
    }
    // A balance that is gone: the asset, or the whole account, has no row after.
    for (address, account) in before.accounts().iter().filter(|(a, _)| *a != left_out) {
        for (asset, amount) in account.balances() {
            let now = after
                .account(address)
                .map_or(0, |a| a.balance(*asset).units());
            if now == 0 && amount.units() > 0 {
                note(address, asset.to_hex(), format!("-{}", amount.units()));
            }
        }
    }
    json!(changes)
}

/// The context-injection entry point: the answer of the production rules to the stored
/// transaction of an `apply` record (`stored` is the record's output, read for `tx_hex` and for the
/// presence of `unsigned_hex`), in the record's form.
///
/// After an accepted transaction the block is taken back and the state must again have the digest
/// the setup states: the stored digest of the setup is an independent statement of the state
/// before, so this judges that the undo restores it.
pub fn apply_injected(
    input: &Value,
    stored: &Value,
    setups: &BTreeMap<String, Value>,
    keys: &dyn Keys,
) -> Outcome<Verdict> {
    let defaults = rules_of(None)?;
    let mut world = checked_world(input, setups, keys, &defaults.milestones)?;
    let own = match input.get("params_for_transaction") {
        Some(overrides) => Some(rules_of(Some(overrides))?),
        None => None,
    };
    let rules = own.as_ref().unwrap_or(&defaults);
    let raw = bytes(stored, "tx_hex")?;
    apply_in(
        &mut world,
        rules,
        &input["context"],
        &raw,
        stored.get("unsigned_hex"),
        true,
    )
}

/// One transaction of stored bytes applied, as a one-transaction block with the context
/// `context`, to the world `world` under the parameters `rules`, in the answer's form of an
/// `apply` record. `unsigned` is the record's `unsigned_hex` member when it has one: a text asks
/// for the unsigned bytes the decoder read, `null` (a transaction too long to store them) is
/// answered `null`, and `None` leaves the member out.
///
/// With `undo` the block of an accepted transaction is taken back and the state must again be
/// what it was; without it the state keeps the block (the sequences of the property level apply
/// one transaction after the other). The digest of a refused transaction is measured on the ledger
/// after the refusal and the harness's own restore, not taken from before: a broken undo of a
/// refused transaction shows in it.
pub fn apply_in(
    world: &mut World<'_>,
    rules: &Rules,
    context: &Value,
    raw: &[u8],
    unsigned: Option<&Value>,
    undo: bool,
) -> Outcome<Verdict> {
    let at = block_at(world, context)?;
    let params = params_of_round(&rules.milestones, 1);
    let before = world.ledger.clone();
    let features = rules.decoder.unwrap_or_else(|| params.seedbed_features());
    let (before_digest, before_height) = (digest_for(world, &features)?, world.height);
    let mut answer = Map::new();
    answer.insert("tx_hex".to_owned(), json!(hex::encode(raw)));
    answer.insert("tx_length".to_owned(), json!(raw.len()));
    answer.insert("tx_sha256".to_owned(), json!(hex::encode(&sha256(raw))));
    world.ledger.begin_scope();
    let judged = judge(&mut world.ledger, params, rules.decoder, &at, raw);
    let settled = match &judged {
        Ok(Judged::Accepted { fee, .. }) => settle(&mut world.ledger, params, &at, &[*fee]),
        _ => Ok(()),
    };
    let log = world.ledger.end_scope();
    settled?;
    let mut left_out: &'static [&'static str] = &[];
    match judged? {
        Judged::Refused {
            code,
            unsigned: bytes_read,
        } => {
            answer.insert("result".to_owned(), json!({ "error": code }));
            answer.insert("digest".to_owned(), digest_for(world, &features)?);
            match (unsigned, bytes_read) {
                (None, _) => {}
                (Some(Value::Null), _) => {
                    answer.insert("unsigned_hex".to_owned(), Value::Null);
                }
                // The decoder read the transaction and the rules refused it: its unsigned bytes
                // are the production decoder's.
                (Some(_), Some(unsigned)) => {
                    answer.insert("unsigned_hex".to_owned(), json!(hex::encode(&unsigned)));
                }
                // The unsigned bytes of a transaction the decoder refused are not read by any
                // code.
                (Some(_), None) => left_out = &["/unsigned_hex"],
            }
        }
        Judged::Accepted {
            txid,
            fee,
            unsigned: unsigned_bytes,
        } => {
            world.height = at.height;
            let [opened, closed, created] = asset_effects(&before, &world.ledger)?;
            answer.insert("result".to_owned(), json!({ "ok": true }));
            answer.insert("txid".to_owned(), json!(txid));
            answer.insert("fee".to_owned(), json!(fee.units().to_string()));
            match unsigned {
                Some(Value::Null) => {
                    answer.insert("unsigned_hex".to_owned(), Value::Null);
                }
                Some(_) => {
                    answer.insert(
                        "unsigned_hex".to_owned(),
                        json!(hex::encode(&unsigned_bytes)),
                    );
                }
                None => {}
            }
            answer.insert(
                "balance_changes".to_owned(),
                balance_changes(world, &before, &at.producer),
            );
            answer.insert("escrow_opened".to_owned(), json!(opened));
            answer.insert("escrow_closed".to_owned(), json!(closed));
            answer.insert("assets_created".to_owned(), json!(created));
            answer.insert("digest".to_owned(), digest_for(world, &features)?);
            if undo {
                // The undo: the block taken back, the state is the one before again.
                (world.ledger.restore(&log))
                    .map_err(|e| failed(format!("the block could not be taken back: {e}")))?;
                world.height = before_height;
                if digest_for(world, &features)? != before_digest {
                    return Err(failed(
                        "after the block is taken back the state is not the setup's",
                    ));
                }
            }
        }
    }
    let value = Value::Object(answer);
    if left_out.is_empty() {
        output(value)
    } else {
        Ok(Verdict::Partial {
            value,
            left_out,
            reason: DECODER_REFUSAL,
        })
    }
}

/// `apply`: the record's signed twin through [`apply_injected`].
pub(super) fn apply(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let signed = ctx.signed.ok_or(SubjectError::NotImplemented)?;
    apply_injected(ctx.input, ctx.expected, &signed.setups, &signed.keys)
}
