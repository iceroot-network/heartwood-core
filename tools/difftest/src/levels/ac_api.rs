//! The judge of the asset release's route corpus (`make api-compare-ac AC=n`).
//!
//! For each chain of the gate corpus the chain's transactions, as the nodes stored them, go to the
//! reference model (`tools/seedbed-model`, as a subject over JSON lines: [`crate::model::python`]),
//! which takes their signatures as recorded (every node already judged them) and judges the rules,
//! the state and the digest by its own code. Then for every registered asset the model's `asset` and
//! `exits` views, and for every account the corpus names its `wallet` view, are compared with the
//! answers the relay gave, through a member table: addresses in text form against the model's
//! hexadecimal, the counters, the creation record, the memo of an exit as text and as hexadecimal.
//! What the model has no view for is derived inside the judge from what it does answer, and the
//! tables below say so line by line.
//!
//! The corpus of the first milestone is the relay's `/asset/list`, `/asset`, `/asset/exits`,
//! `/account/all-balances`, and the block and transaction views of every transaction of the chain
//! (the corpus of `docs/spec/assets.md`; the indexer's routes, `/network/configuration`,
//! `/network/fees` and the per-asset totals are the completion group's).
//!
//! The judge prints, per route, the number of answers it compared and the number of differences,
//! and the target fails on any difference and on a corpus that asks nothing: a run that compared
//! zero answers never passes. Self-checks that need no model run on every answer: `hosted = issued
//! - burned - migrated_out`, and, where the corpus lists every holder, the balances of an asset
//! plus what is locked equal its `hosted`.
//!
//! A named limit, stated on the gate page: the model's answers are independent of the node, but
//! the mapping of this file (the tables) is written by a lane that reads the node's API, so a wrong
//! row of a table is a judge's mistake and not a node's. The tables are tested against the model's
//! own answers and the shapes of `docs/spec/api.md`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};

use crate::ac_supply::{Expected, FUNDED_LIMIT, Supply};
use crate::live_id::run::Res;
use crate::model::python::Model;

/// The asset id of ROOT: 64 zeros.
pub const ROOT_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// What the model answers for the views the judge asks.
pub trait ModelViews {
    /// The model's `asset` view of `id` (hexadecimal), `None` when it is not registered.
    fn asset(&mut self, id: &str) -> Res<Option<Value>>;
    /// The model's `asset_list` view with the filters `creator` (hexadecimal) and `symbol`.
    fn asset_list(&mut self, creator: Option<&str>, symbol: Option<&str>) -> Res<Value>;
    /// The model's `exits` view of `id`, `None` when it is not registered.
    fn exits(&mut self, id: &str) -> Res<Option<Value>>;
    /// The model's `wallet` view of the account `address` (hexadecimal).
    fn wallet(&mut self, address: &str) -> Res<Value>;
    /// The model's `decode` of the stored transaction `hex`.
    fn decode(&mut self, hex: &str) -> Res<Value>;
    /// The model's record of the block at `height` of the replay: its accepted transactions with
    /// their fees and the change each made to the balances; `None` for another height.
    fn block(&mut self, height: u64) -> Res<Option<Value>>;
}

/// The answers of the relay the corpus holds, by route.
#[derive(Debug, Clone, Default)]
pub struct Answers {
    /// `/asset`, by asset id.
    pub asset: BTreeMap<String, Value>,
    /// `/asset/list` without a filter.
    pub asset_list: Option<Value>,
    /// `/asset/list` with a filter: `(creator text, symbol, answer)`.
    pub asset_list_filtered: Vec<(Option<String>, Option<String>, Value)>,
    /// `/asset/exits`, by asset id.
    pub exits: BTreeMap<String, Value>,
    /// `/account/all-balances`, by address text.
    pub balances: BTreeMap<String, Value>,
    /// `/block/transaction`, by transaction id, with the transaction's raw bytes in `raw`.
    pub transaction: BTreeMap<String, Value>,
}

/// A chain of the gate corpus with what the relay answered about it.
#[derive(Debug, Clone)]
pub struct Corpus {
    /// The address prefix of the network.
    pub hrp: Hrp,
    /// Whether the corpus lists every account that holds an asset (the conservation self-check).
    pub every_holder: bool,
    /// Whether the model's ROOT is the collector's funding and not a supply (a live corpus): then
    /// ROOT's counters are not compared with the model but with `supply`.
    pub funded: bool,
    /// What the chain holds that ROOT's counters follow from (`ac_supply`); a funded corpus
    /// without it cannot have its ROOT counters checked, which the judge reports.
    pub supply: Option<Supply>,
    /// What the relay answered.
    pub answers: Answers,
}

/// The count of one route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteCount {
    /// The answers compared.
    pub answers: usize,
    /// What differed, one line each.
    pub differences: Vec<String>,
}

/// What the judge found: one row per route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The rows.
    pub routes: BTreeMap<&'static str, RouteCount>,
    /// What the judge says besides the table, such as the figures of a recomputation.
    pub notes: Vec<String>,
}

impl Report {
    fn count(&mut self, route: &'static str) -> &mut RouteCount {
        self.routes.entry(route).or_default()
    }

    fn differ(&mut self, route: &'static str, what: String) {
        self.count(route).differences.push(what);
    }

    /// The answers compared, over every route.
    pub fn compared(&self) -> usize {
        self.routes.values().map(|r| r.answers).sum()
    }

    /// The differences, over every route.
    pub fn differences(&self) -> usize {
        self.routes.values().map(|r| r.differences.len()).sum()
    }

    /// Whether the corpus passes: at least one answer compared and no difference.
    pub fn passes(&self) -> bool {
        self.compared() > 0 && self.differences() == 0
    }

    /// The table the target prints: the route, the answers compared, the differences.
    pub fn table(&self) -> String {
        let mut out = String::from("route\tanswers compared\tdifferences\n");
        for (route, count) in &self.routes {
            out.push_str(&format!(
                "{route}\t{}\t{}\n",
                count.answers,
                count.differences.len()
            ));
        }
        for (route, count) in &self.routes {
            for line in &count.differences {
                out.push_str(&format!("DIFFERENCE\t{route}\t{line}\n"));
            }
        }
        out.push_str(&format!(
            "total\t{}\t{}\n",
            self.compared(),
            self.differences()
        ));
        out
    }
}

/// The model's hexadecimal address as the network's text.
fn text_of(hex_address: &str, hrp: Hrp) -> Option<String> {
    let bytes = heartwood_primitives::hex::decode_array::<32>(hex_address).ok()?;
    Some(Address::from_bytes(bytes).to_text(hrp))
}

/// The text of an address as the model's hexadecimal.
fn hex_of(text: &str, hrp: Hrp) -> Option<String> {
    let address = Address::parse(text, hrp).ok()?;
    Some(heartwood_primitives::hex::encode(address.as_bytes()))
}

fn at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(value);
    }
    value.pointer(path)
}

fn string_of(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some("null".to_owned()),
        _ => None,
    }
}

/// How a value of the model is turned into what the API prints.
#[derive(Clone, Copy)]
enum Conv {
    /// The same text or number.
    Plain,
    /// A hexadecimal address that the API prints as text with the network's prefix.
    Address,
    /// The hexadecimal of UTF-8 text that the API prints as the text.
    Utf8,
}

/// One member of a table: the model's pointer, the API's pointer and the conversion.
type Row = (&'static str, &'static str, Conv);

fn convert(model: Option<&Value>, conv: Conv, hrp: Hrp) -> Option<String> {
    let text = string_of(model)?;
    match conv {
        Conv::Plain => Some(text),
        Conv::Address => text_of(&text, hrp),
        Conv::Utf8 => {
            let bytes = heartwood_primitives::hex::decode(&text).ok()?;
            String::from_utf8(bytes).ok()
        }
    }
}

/// Compare the members of `rows` of one model view and one API object; the differences, as lines.
fn compare_rows(model: &Value, api: &Value, rows: &[Row], hrp: Hrp, what: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (model_path, api_path, conv) in rows {
        let want = convert(at(model, model_path), *conv, hrp);
        let got = string_of(at(api, api_path));
        if want != got {
            out.push(format!(
                "{what}: {api_path} is {got:?}, the model says {want:?} ({model_path})"
            ));
        }
    }
    out
}

/// The members of `Asset` (api.md 4.19) against the model's `asset` view: member by member.
const ASSET_ROWS: [Row; 15] = [
    ("/asset_id", "/currency/metadata/asset_id", Conv::Plain),
    ("/symbol", "/currency/symbol", Conv::Plain),
    ("/decimals", "/currency/decimals", Conv::Plain),
    ("/name", "/name", Conv::Plain),
    ("/supply_policy", "/supply_policy", Conv::Plain),
    ("/supply/issued", "/counters/issued", Conv::Plain),
    ("/supply/burned", "/counters/burned", Conv::Plain),
    (
        "/supply/migrated_out",
        "/counters/migrated_out",
        Conv::Plain,
    ),
    ("/supply/hosted", "/counters/hosted", Conv::Plain),
    ("/supply/hosted", "/supply", Conv::Plain),
    ("/supply/locked", "/locked", Conv::Plain),
    (
        "/metadata/content_hash",
        "/metadata/content_hash",
        Conv::Plain,
    ),
    ("/metadata/uri", "/metadata/uri", Conv::Plain),
    (
        "/created/transaction_id",
        "/created/transaction_identifier/hash",
        Conv::Plain,
    ),
    ("/created/height", "/created/height", Conv::Plain),
];

/// The members of an asset that are not the same in form: the creator, and the authority slot.
fn compare_asset(model: &Value, api: &Value, hrp: Hrp) -> Vec<String> {
    compare_asset_with(model, api, hrp, None)
}

/// The members of ROOT's counters, as the API prints them, and which of them is which of the
/// spec's: `(API pointer, which counter)`; `hosted` is both `/counters/hosted` and `/supply`.
const ROOT_COUNTERS: [(&str, &str); 4] = [
    ("/counters/issued", "issued"),
    ("/counters/burned", "burned"),
    ("/counters/hosted", "hosted"),
    ("/supply", "hosted"),
];

/// [`compare_asset`], where a ROOT with `root_spec` has its four counters (`issued`, `burned`,
/// `hosted`, `supply`) checked against the spec's recomputation from the chain
/// (`docs/spec/economics.md`, "Supply counters") and not against the model's, which on a funded
/// corpus is the collector's funding and not a supply.
fn compare_asset_with(
    model: &Value,
    api: &Value,
    hrp: Hrp,
    root_spec: Option<&Expected>,
) -> Vec<String> {
    let id = string_of(model.get("asset_id")).unwrap_or_default();
    let what = format!("asset {id}");
    let mut out = Vec::new();
    let is_root = id == ROOT_ID;
    let by_spec = is_root && root_spec.is_some();
    for (model_path, api_path, conv) in ASSET_ROWS {
        if by_spec && ROOT_COUNTERS.iter().any(|(path, _)| *path == api_path) {
            continue;
        }
        // ROOT has no pointer and no creation record: the API says `null` or leaves the member out.
        if is_root && (api_path.starts_with("/metadata/") || api_path.starts_with("/created/")) {
            continue;
        }
        // A metadata pointer the model has not set is `null` in both.
        if model_path.starts_with("/metadata/") && model.get("metadata").is_none_or(Value::is_null)
        {
            if api.get("metadata").is_some_and(|m| !m.is_null()) {
                out.push(format!(
                    "{what}: the API has a metadata pointer, the model has none"
                ));
            }
            continue;
        }
        out.extend(compare_rows(
            model,
            api,
            &[(model_path, api_path, conv)],
            hrp,
            &what,
        ));
    }
    if let (true, Some(spec)) = (is_root, root_spec) {
        for (api_path, counter) in ROOT_COUNTERS {
            let want = match counter {
                "issued" => spec.issued,
                "burned" => spec.burned,
                _ => spec.hosted,
            };
            let want = want.to_string();
            let got = string_of(at(api, api_path));
            if got.as_deref() != Some(want.as_str()) {
                out.push(format!(
                    "{what}: {api_path} is {got:?}, the spec's recomputation from the chain says Some({want:?}) (economics.md, Supply counters)"
                ));
            }
        }
    }
    if is_root {
        // ROOT's members are the identity layer's; only the name and the policy are the layer's.
        return out
            .into_iter()
            .filter(|line| !line.contains("/created/"))
            .collect();
    }
    out.extend(compare_rows(
        model,
        api,
        &[("/created/creator", "/created/creator", Conv::Address)],
        hrp,
        &what,
    ));
    // The authority slot: `protocol`, `renounced`, or a holder and a pending proposal.
    let slot = model.pointer("/authorities/asset");
    let api_slot = api.pointer("/authorities/asset");
    match (slot, api_slot) {
        (Some(Value::String(a)), Some(Value::String(b))) if a == b => {}
        (Some(held), Some(api_held)) if held.is_object() && api_held.is_object() => {
            out.extend(compare_rows(
                held,
                api_held,
                &[("/holder", "/holder", Conv::Address)],
                hrp,
                &what,
            ));
            let want = held
                .get("pending")
                .and_then(Value::as_str)
                .and_then(|p| text_of(p, hrp));
            let got = api_held
                .get("pending")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if want != got {
                out.push(format!(
                    "{what}: the pending holder is {got:?}, the model says {want:?}"
                ));
            }
        }
        (a, b) => out.push(format!(
            "{what}: the authority is {b:?}, the model says {a:?}"
        )),
    }
    // The books: hosted = issued - burned - migrated_out, in the API's own members.
    let number = |p: &str| -> Option<u128> { api.pointer(p)?.as_str()?.parse().ok() };
    if let (Some(i), Some(b), Some(m), Some(h)) = (
        number("/counters/issued"),
        number("/counters/burned"),
        number("/counters/migrated_out"),
        number("/counters/hosted"),
    ) && i.checked_sub(b).and_then(|r| r.checked_sub(m)) != Some(h)
    {
        out.push(format!(
            "{what}: hosted {h} is not issued {i} - burned {b} - migrated_out {m}"
        ));
    }
    out
}

/// The exit query against the model's `exits` view.
fn compare_exits(model: &Value, api: &Value, hrp: Hrp) -> Vec<String> {
    let id = string_of(model.get("asset_id")).unwrap_or_default();
    let what = format!("exits of {id}");
    let mut out = compare_rows(
        model,
        api,
        &[
            ("/asset_id", "/asset_id", Conv::Plain),
            ("/migrated_out", "/migrated_out", Conv::Plain),
            ("/count", "/total_count", Conv::Plain),
            ("/note", "/note", Conv::Plain),
        ],
        hrp,
        &what,
    );
    let (model_rows, api_rows) = (
        model.get("exits").and_then(Value::as_array),
        api.get("exits").and_then(Value::as_array),
    );
    match (model_rows, api_rows) {
        (Some(m), Some(a)) if m.len() == a.len() => {
            for (i, (row, got)) in m.iter().zip(a).enumerate() {
                out.extend(compare_rows(
                    row,
                    got,
                    &[
                        (
                            "/transaction_id",
                            "/transaction_identifier/hash",
                            Conv::Plain,
                        ),
                        ("/height", "/height", Conv::Plain),
                        ("/sender", "/sender", Conv::Address),
                        ("/amount", "/amount", Conv::Plain),
                        ("/memo/text", "/memo/text", Conv::Plain),
                        ("/memo/hex", "/memo/hex", Conv::Plain),
                    ],
                    hrp,
                    &format!("{what}, exit {i}"),
                ));
            }
        }
        (m, a) => out.push(format!(
            "{what}: the API lists {:?} exits, the model {:?}",
            a.map(Vec::len),
            m.map(Vec::len)
        )),
    }
    out
}

/// The asset balances of an account: `(asset id, balance)` of the non-ROOT entries that are above
/// zero, from the model's `wallet` view.
fn model_balances(wallet: &Value) -> BTreeMap<String, String> {
    wallet
        .get("balances")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|b| {
            let id = b.get("asset_id")?.as_str()?;
            let value = b.get("balance")?.as_str()?;
            (id != ROOT_ID && value != "0").then(|| (id.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The non-ROOT balances above zero of the `spendable` entry of `/account/all-balances`.
fn api_balances(answer: &Value) -> BTreeMap<String, String> {
    answer
        .get("account_balances")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("balance_type").and_then(Value::as_str) == Some("spendable"))
        .flat_map(|entry| {
            entry
                .get("balances")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|amount| {
            let id = amount.pointer("/currency/metadata/asset_id")?.as_str()?;
            let value = amount.get("value")?.as_str()?;
            (id != ROOT_ID && value != "0").then(|| (id.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The operations of a transaction as the sum of what each account gains in each asset, the fee
/// apart (`FEE`, `REWARD` and `DONATION` operations are not the transaction's own).
fn operation_sums(answer: &Value, hrp: Hrp) -> BTreeMap<(String, String), i128> {
    let mut sums: BTreeMap<(String, String), i128> = BTreeMap::new();
    let operations = answer
        .pointer("/transaction/operations")
        .and_then(Value::as_array);
    for op in operations.into_iter().flatten() {
        let kind = op.get("type").and_then(Value::as_str).unwrap_or("");
        if ["FEE", "REWARD", "DONATION"].contains(&kind) {
            continue;
        }
        let (Some(account), Some(value), Some(asset)) = (
            op.pointer("/account/address").and_then(Value::as_str),
            op.pointer("/amount/value").and_then(Value::as_str),
            op.pointer("/amount/currency/metadata/asset_id")
                .and_then(Value::as_str),
        ) else {
            continue;
        };
        let (Some(hex), Ok(amount)) = (hex_of(account, hrp), value.parse::<i128>()) else {
            continue;
        };
        *sums.entry((hex, asset.to_owned())).or_default() += amount;
    }
    sums.retain(|_, v| *v != 0);
    sums
}

/// The members of a transaction view against the model's decode of the same bytes: `(model
/// pointer, API pointer under `/transaction/metadata/body`, conversion)`, by the operation's name.
fn body_rows(type_name: &str) -> Option<&'static [Row]> {
    const ASSET_ID: Row = ("/asset", "/asset_id", Conv::Plain);
    Some(match type_name {
        "ASSET_CREATE" => &[
            ("/name_hex", "/name", Conv::Utf8),
            ("/symbol_hex", "/symbol", Conv::Utf8),
            ("/decimals", "/decimals", Conv::Plain),
            ("/supply", "/supply", Conv::Plain),
        ],
        "ASSET_METADATA_UPDATE" => &[ASSET_ID],
        "AUTHORITY_PROPOSE" => &[
            ASSET_ID,
            ("/role", "/role", Conv::Plain),
            ("/holder", "/holder", Conv::Address),
        ],
        "AUTHORITY_ACCEPT" | "AUTHORITY_CANCEL" | "AUTHORITY_RENOUNCE" => {
            &[ASSET_ID, ("/role", "/role", Conv::Plain)]
        }
        "ASSET_EXIT" | "BURN" => &[ASSET_ID, ("/amount", "/amount", Conv::Plain)],
        "TRANSFER" => &[ASSET_ID],
        "TIME_LOCK_TRANSFER" | "TIME_LOCK_CLAIM" => &[ASSET_ID],
        "HTLC_LOCK" => &[
            ASSET_ID,
            ("/recipient", "/recipient", Conv::Address),
            ("/amount", "/amount", Conv::Plain),
            ("/hash_lock", "/hash_lock", Conv::Plain),
            ("/expiry_height", "/expiry_height", Conv::Plain),
        ],
        "HTLC_CLAIM" => &[
            ASSET_ID,
            ("/escrow_id", "/lock_id", Conv::Plain),
            ("/secret", "/secret", Conv::Plain),
        ],
        "HTLC_REFUND" => &[ASSET_ID, ("/escrow_id", "/lock_id", Conv::Plain)],
        "SWAP" => &[
            ("/offer/maker", "/maker", Conv::Address),
            ("/offer/give_asset", "/give_asset", Conv::Plain),
            ("/offer/give_amount", "/give_amount", Conv::Plain),
            ("/offer/want_asset", "/want_asset", Conv::Plain),
            ("/offer/want_amount", "/want_amount", Conv::Plain),
            ("/offer/expiry_height", "/expiry_height", Conv::Plain),
            ("/offer/maker_nonce", "/maker_nonce", Conv::Plain),
        ],
        _ => return None,
    })
}

/// The lists of a body: `(model list, API list, member rows)`: a transfer's items against its
/// outputs, a creation's distribution, a time-locked transfer's entries and a claim's ids.
fn list_rows(type_name: &str) -> &'static [(&'static str, &'static str, &'static [Row])] {
    match type_name {
        "TRANSFER" => &[(
            "/items",
            "/outputs",
            &[
                ("/amount", "/amount", Conv::Plain),
                ("/recipient", "/recipient", Conv::Address),
            ],
        )],
        "ASSET_CREATE" => &[(
            "/distribution",
            "/distribution",
            &[
                ("/amount", "/amount", Conv::Plain),
                ("/recipient", "/recipient", Conv::Address),
            ],
        )],
        "TIME_LOCK_TRANSFER" => &[(
            "/entries",
            "/entries",
            &[
                ("/amount", "/amount", Conv::Plain),
                ("/recipient", "/recipient", Conv::Address),
                ("/unlock_slot", "/unlock_slot", Conv::Plain),
            ],
        )],
        _ => &[],
    }
}

fn compare_body(
    model_body: &Value,
    api_body: &Value,
    type_name: &str,
    hrp: Hrp,
    what: &str,
) -> Vec<String> {
    let Some(rows) = body_rows(type_name) else {
        return vec![format!("{what}: no member table for {type_name}")];
    };
    let mut out = compare_rows(model_body, api_body, rows, hrp, what);
    for (model_list, api_list, members) in list_rows(type_name) {
        let (m, a) = (
            model_body.pointer(model_list).and_then(Value::as_array),
            api_body.pointer(api_list).and_then(Value::as_array),
        );
        match (m, a) {
            (Some(m), Some(a)) if m.len() == a.len() => {
                for (i, (x, y)) in m.iter().zip(a).enumerate() {
                    out.extend(compare_rows(
                        x,
                        y,
                        members,
                        hrp,
                        &format!("{what}, {api_list}[{i}]"),
                    ));
                }
            }
            (m, a) => out.push(format!(
                "{what}: {api_list} has {:?} entries, the model {:?}",
                a.map(Vec::len),
                m.map(Vec::len)
            )),
        }
    }
    if type_name == "TIME_LOCK_CLAIM" {
        let want: Vec<String> = model_body
            .get("ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let got: Vec<String> = api_body
            .get("lock_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if want != got {
            out.push(format!("{what}: lock_ids differ from the model's ids"));
        }
    }
    out
}

/// ROOT's counters by the spec, for a funded corpus: `None` for any other corpus, and for a funded
/// corpus that holds no supply record or no answer for ROOT, which is a difference of its own (a
/// check that cannot run must not pass as one that did). The figures and what the record lacks go
/// to the report's notes; what contradicts the spec's relations is a difference.
fn root_supply(corpus: &Corpus, report: &mut Report) -> Option<Expected> {
    if !corpus.funded {
        return None;
    }
    let Some(supply) = &corpus.supply else {
        report.differ(
            "/asset",
            "the corpus is funded and holds no supply record: ROOT's counters have nothing to be checked against".to_owned(),
        );
        return None;
    };
    if !corpus.answers.asset.contains_key(ROOT_ID) {
        report.differ(
            "/asset",
            "the corpus is funded and holds no answer for ROOT: its counters were not checked"
                .to_owned(),
        );
    }
    let expected = supply.recompute();
    for problem in &expected.problems {
        report.differ("/asset", format!("ROOT supply record: {problem}"));
    }
    report.notes.push(format!(
        "ROOT supply recomputed from {} blocks: issued {}, burned {}, hosted {}",
        supply.blocks.len(),
        expected.issued,
        expected.burned,
        expected.hosted
    ));
    for note in &expected.notes {
        report.notes.push(format!("ROOT supply: {note}"));
    }
    Some(expected)
}

/// Judge `corpus` against the model's views.
pub fn judge(corpus: &Corpus, model: &mut dyn ModelViews) -> Res<Report> {
    let hrp = corpus.hrp;
    let mut report = Report::default();
    let answers = &corpus.answers;

    // On a funded corpus ROOT's counters are the spec's recomputation from the chain.
    let root_spec = root_supply(corpus, &mut report);

    for (id, api) in &answers.asset {
        let row = report.count("/asset");
        row.answers += 1;
        let view = model.asset(id)?;
        let object = api.get("asset").unwrap_or(api);
        match view {
            None => report.differ(
                "/asset",
                format!("asset {id} is answered, the model has no such asset"),
            ),
            Some(view) => {
                for line in compare_asset_with(&view, object, hrp, root_spec.as_ref()) {
                    report.differ("/asset", line);
                }
            }
        }
    }

    if let Some(list) = &answers.asset_list {
        report.count("/asset/list").answers += 1;
        let view = model.asset_list(None, None)?;
        for line in compare_list(&view, list, hrp) {
            report.differ("/asset/list", line);
        }
    }
    for (creator, symbol, list) in &answers.asset_list_filtered {
        report.count("/asset/list").answers += 1;
        let creator_hex = match creator {
            Some(text) => {
                Some(hex_of(text, hrp).ok_or_else(|| format!("{text:?} is not an address"))?)
            }
            None => None,
        };
        let view = model.asset_list(creator_hex.as_deref(), symbol.as_deref())?;
        for line in compare_list(&view, list, hrp) {
            report.differ(
                "/asset/list",
                format!("filter {creator:?} {symbol:?}: {line}"),
            );
        }
    }

    for (id, api) in &answers.exits {
        report.count("/asset/exits").answers += 1;
        match model.exits(id)? {
            None => report.differ(
                "/asset/exits",
                format!("{id}: answered, the model has no such asset"),
            ),
            Some(view) => {
                for line in compare_exits(&view, api, hrp) {
                    report.differ("/asset/exits", line);
                }
            }
        }
    }

    let mut held: BTreeMap<String, u128> = BTreeMap::new();
    for (address, api) in &answers.balances {
        report.count("/account/all-balances").answers += 1;
        let Some(hex) = hex_of(address, hrp) else {
            report.differ(
                "/account/all-balances",
                format!("{address} is not an address of the network"),
            );
            continue;
        };
        let want = model_balances(&model.wallet(&hex)?);
        let got = api_balances(api);
        if want != got {
            report.differ(
                "/account/all-balances",
                format!("{address}: the API holds {got:?}, the model {want:?}"),
            );
        }
        for (asset, value) in &got {
            *held.entry(asset.clone()).or_default() += value.parse::<u128>().unwrap_or(0);
        }
    }
    if corpus.every_holder {
        for (id, api) in &answers.asset {
            let object = api.get("asset").unwrap_or(api);
            let number = |p: &str| -> Option<u128> { object.pointer(p)?.as_str()?.parse().ok() };
            if let (Some(hosted), Some(locked)) = (number("/counters/hosted"), number("/locked")) {
                let balances = held.get(id).copied().unwrap_or(0);
                if id != ROOT_ID && balances + locked != hosted {
                    report.differ(
                        "/asset",
                        format!("asset {id}: the balances {balances} and the locked {locked} are not hosted {hosted}"),
                    );
                }
            }
        }
    }

    for (id, api) in &answers.transaction {
        report.count("/block/transaction").answers += 1;
        let Some(raw) = api.get("raw").and_then(Value::as_str) else {
            report.differ(
                "/block/transaction",
                format!("{id}: the corpus holds no raw bytes"),
            );
            continue;
        };
        let decoded = model.decode(raw)?;
        let meta = api
            .pointer("/transaction/metadata")
            .cloned()
            .unwrap_or(Value::Null);
        let type_name = meta.get("type_name").and_then(Value::as_str).unwrap_or("");
        let model_kind = decoded.get("kind").and_then(Value::as_str).unwrap_or("");
        if model_kind.to_ascii_uppercase() != type_name {
            report.differ(
                "/block/transaction",
                format!("{id}: the API says {type_name}, the model decodes {model_kind}"),
            );
            continue;
        }
        if decoded.get("txid").and_then(Value::as_str) != Some(id.as_str()) {
            report.differ(
                "/block/transaction",
                format!(
                    "{id}: the model's id of the bytes is {:?}",
                    decoded.get("txid")
                ),
            );
        }
        let (model_body, api_body) = (
            decoded.get("body").cloned().unwrap_or(Value::Null),
            meta.get("body").cloned().unwrap_or(Value::Null),
        );
        for line in compare_body(
            &model_body,
            &api_body,
            type_name,
            hrp,
            &format!("transaction {id}"),
        ) {
            report.differ("/block/transaction", line);
        }
        // The memo of an exit is in the transaction view as the text the exit query shows.
        if type_name == "ASSET_EXIT" && meta.get("memo").and_then(Value::as_str).is_none() {
            report.differ(
                "/block/transaction",
                format!("{id}: the view of an exit carries no memo"),
            );
        }
        // The operations: per account and asset, the sum of the amounts is the model's change of
        // the transaction, the fee apart.
        let height = api
            .pointer("/block_identifier/index")
            .and_then(Value::as_u64);
        let record = match height {
            Some(h) => model.block(h)?,
            None => None,
        };
        let recorded = record
            .as_ref()
            .and_then(|b| b.get("transactions"))
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|t| t.get("transaction_id").and_then(Value::as_str) == Some(id.as_str()))
            });
        let Some(recorded) = recorded else {
            report.differ(
                "/block/transaction",
                format!("{id}: the model's replay has no such transaction at height {height:?}"),
            );
            continue;
        };
        let mut want: BTreeMap<(String, String), i128> = BTreeMap::new();
        for (account, by_asset) in recorded
            .get("balance_changes")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            for (asset, delta) in by_asset.as_object().into_iter().flatten() {
                if let Some(n) = delta.as_str().and_then(|d| d.parse::<i128>().ok()) {
                    want.insert((account.clone(), asset.clone()), n);
                }
            }
        }
        // The model's change of the sender's ROOT holds the fee; the operations list it apart.
        let fee: i128 = recorded
            .get("fee")
            .and_then(Value::as_str)
            .and_then(|f| f.parse().ok())
            .unwrap_or(0);
        if let Some(sender) = meta
            .get("sender")
            .and_then(Value::as_str)
            .and_then(|s| hex_of(s, hrp))
        {
            *want.entry((sender, ROOT_ID.to_owned())).or_default() += fee;
        }
        want.retain(|_, v| *v != 0);
        let sums = operation_sums(api, hrp);
        if want != sums {
            report.differ(
                "/block/transaction",
                format!("{id}: the operations sum to {sums:?}, the model's changes are {want:?}"),
            );
        }
    }
    Ok(report)
}

fn compare_list(model: &Value, api: &Value, hrp: Hrp) -> Vec<String> {
    let mut out = Vec::new();
    let (m, a) = (
        model.get("assets").and_then(Value::as_array),
        api.get("assets").and_then(Value::as_array),
    );
    let total_model = model.get("total_count").and_then(Value::as_u64);
    let total_api = api.get("total_count").and_then(Value::as_u64);
    if total_model != total_api {
        out.push(format!(
            "total_count is {total_api:?}, the model says {total_model:?}"
        ));
    }
    match (m, a) {
        (Some(m), Some(a)) => {
            // The model lists the registered natives only; ROOT is the API's first.
            let api_natives: Vec<&Value> = a
                .iter()
                .filter(|x| {
                    x.pointer("/currency/metadata/asset_id")
                        .and_then(Value::as_str)
                        != Some(ROOT_ID)
                })
                .collect();
            let model_natives: Vec<&Value> = m
                .iter()
                .filter(|x| x.get("asset_id").and_then(Value::as_str) != Some(ROOT_ID))
                .collect();
            if api_natives.len() != model_natives.len() {
                out.push(format!(
                    "the API lists {} native assets, the model {}",
                    api_natives.len(),
                    model_natives.len()
                ));
            } else {
                for (x, y) in model_natives.iter().zip(&api_natives) {
                    out.extend(compare_asset(x, y, hrp));
                }
            }
        }
        _ => out.push("an answer holds no list of assets".to_owned()),
    }
    out
}

/// How the model's replay treats the signatures of the stored transactions: `recorded` takes them
/// as recorded (every node already judged them), the default; `verified` sends each one the model
/// does not hold to the production verifier, so a run can speak for signature validity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Signatures {
    /// The signatures are taken as recorded.
    #[default]
    Recorded,
    /// Each signature the model does not hold is judged by the production verifier.
    Verified,
}

impl Signatures {
    /// The member of the model's `replay` request.
    pub fn request(self) -> &'static str {
        match self {
            Signatures::Recorded => "recorded",
            Signatures::Verified => "verified",
        }
    }

    /// The mode a `--signatures` value names.
    pub fn parse(text: &str) -> Option<Signatures> {
        match text {
            "recorded" => Some(Signatures::Recorded),
            "verified" => Some(Signatures::Verified),
            _ => None,
        }
    }
}

/// The answer to a call the model makes during a verified replay: the production verifier.
fn answer_call(call: &str, args: &Value) -> Result<Value, String> {
    match call {
        "verify" => crate::model::verify_call::answer_verify(args),
        other => Err(format!("the model asked for a {other} with no key pool on")),
    }
}

/// The model of `tools/seedbed-model` as the views the judge asks.
pub struct PythonViews {
    model: Model,
    /// How many signatures the production verifier judged, when the replay was `verified`.
    verified_signatures: Option<u64>,
}

impl PythonViews {
    /// Start the model and replay the chain: `setup` steps (the genesis balances), then `blocks`
    /// of stored transactions, taking their signatures as recorded.
    pub fn replay(
        dir: &Path,
        setup: &Value,
        blocks: &Value,
        milestones: Option<&Value>,
    ) -> Res<PythonViews> {
        PythonViews::replay_with(dir, setup, blocks, milestones, None)
    }

    /// [`PythonViews::replay`] on a chain whose parameters the model is told (`reset`'s `params`:
    /// the chain id, and the genesis hash in hexadecimal, which the ids of the assets come from).
    pub fn replay_with(
        dir: &Path,
        setup: &Value,
        blocks: &Value,
        milestones: Option<&Value>,
        params: Option<&Value>,
    ) -> Res<PythonViews> {
        PythonViews::replay_signed(dir, setup, blocks, milestones, params, Signatures::Recorded)
    }

    /// [`PythonViews::replay_with`] with the mode of the signatures named.
    pub fn replay_signed(
        dir: &Path,
        setup: &Value,
        blocks: &Value,
        milestones: Option<&Value>,
        params: Option<&Value>,
        signatures: Signatures,
    ) -> Res<PythonViews> {
        let mut model = Model::start(dir).map_err(|e| e.to_string())?;
        let mut reset = json!({ "op": "reset" });
        if let Some(params) = params {
            reset["params"] = params.clone();
        }
        model.ask(&reset).map_err(|e| e.to_string())?;
        if let Some(milestones) = milestones {
            // A milestone file is `entries`, or a complete file as a node reads it.
            let count = milestones["entries"]
                .as_array()
                .or_else(|| milestones["file"]["milestones"].as_array())
                .map_or(1, Vec::len);
            model.set_entries(count);
        }
        model
            .ask(&json!({ "op": "setup", "steps": setup }))
            .map_err(|e| e.to_string())?;
        let mut request =
            json!({ "op": "replay", "blocks": blocks, "signatures": signatures.request() });
        if let Some(milestones) = milestones {
            request["milestones"] = milestones.clone();
        }
        let answer = model
            .ask_with(&request, &mut answer_call)
            .map_err(|e| e.to_string())?;
        let refused = answer["blocks"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|b| b["results"].as_array().into_iter().flatten())
            .filter(|r| r.get("error").is_some())
            .count();
        if refused > 0 {
            return Err(format!(
                "the model refused {refused} transactions of the chain: the chain's blocks hold only what the nodes accepted"
            ));
        }
        let verified_signatures = (signatures == Signatures::Verified)
            .then(|| answer["caller_verified_signatures"].as_u64().unwrap_or(0));
        Ok(PythonViews {
            model,
            verified_signatures,
        })
    }

    /// How many signatures the production verifier judged: `None` for a `recorded` replay.
    pub fn verified_signatures(&self) -> Option<u64> {
        self.verified_signatures
    }

    fn view(&mut self, request: Value) -> Res<Value> {
        let answer = self.model.ask(&request).map_err(|e| e.to_string())?;
        Ok(answer.get("view").cloned().unwrap_or(Value::Null))
    }
}

impl ModelViews for PythonViews {
    fn asset(&mut self, id: &str) -> Res<Option<Value>> {
        let view = self.view(json!({ "op": "view", "view": "asset", "id": id }))?;
        Ok((!view.is_null()).then_some(view))
    }

    fn asset_list(&mut self, creator: Option<&str>, symbol: Option<&str>) -> Res<Value> {
        let mut request = json!({ "op": "view", "view": "asset_list" });
        if let Some(creator) = creator {
            request["creator"] = json!(creator);
        }
        if let Some(symbol) = symbol {
            request["symbol"] = json!(symbol);
        }
        self.view(request)
    }

    fn exits(&mut self, id: &str) -> Res<Option<Value>> {
        let view = self.view(json!({ "op": "view", "view": "exits", "id": id }))?;
        Ok((!view.is_null()).then_some(view))
    }

    fn wallet(&mut self, address: &str) -> Res<Value> {
        self.view(json!({ "op": "view", "view": "wallet", "id": address }))
    }

    fn decode(&mut self, hex: &str) -> Res<Value> {
        self.model
            .ask(&json!({ "op": "decode", "hex": hex }))
            .map_err(|e| e.to_string())
    }

    fn block(&mut self, height: u64) -> Res<Option<Value>> {
        let view = self.view(json!({ "op": "view", "view": "block", "height": height }))?;
        Ok((!view.is_null()).then_some(view))
    }
}

/// A corpus directory: `corpus.json` (the network's prefix, the model's `setup` steps and the
/// chain's `blocks`, optionally `milestones` and `everyHolder`) beside `answers/<route>/<key>.json`.
pub struct Directory {
    /// The corpus.
    pub corpus: Corpus,
    /// The model's setup steps.
    pub setup: Value,
    /// The chain's blocks, as the model's `replay` takes them.
    pub blocks: Value,
    /// The milestone file and round schedule of the chain, when it has more than one entry.
    pub milestones: Option<Value>,
    /// The model's parameters for the chain (`chain_id`, `genesis_hash`), when the corpus names them.
    pub params: Option<Value>,
}

impl Directory {
    /// Read the corpus directory `dir`.
    pub fn load(dir: &Path) -> Res<Directory> {
        let read = |path: &Path| -> Res<Value> {
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
        };
        let head = read(&dir.join("corpus.json"))?;
        let hrp = head
            .get("hrp")
            .and_then(Value::as_str)
            .and_then(Hrp::from_text)
            .ok_or("corpus.json: \"hrp\" is the network's address prefix")?;
        let mut answers = Answers::default();
        let files = |route: &str| -> Res<Vec<(String, Value)>> {
            let path = dir.join("answers").join(route);
            let Ok(entries) = fs::read_dir(&path) else {
                return Ok(Vec::new());
            };
            let mut names: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            names.sort();
            names
                .iter()
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .map(|p| {
                    let key = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_owned();
                    Ok((key, read(p)?))
                })
                .collect()
        };
        answers.asset = files("asset")?.into_iter().collect();
        answers.exits = files("exits")?.into_iter().collect();
        answers.balances = files("balances")?.into_iter().collect();
        answers.transaction = files("transaction")?.into_iter().collect();
        answers.asset_list = files("asset-list")?.into_iter().next().map(|(_, v)| v);
        for (_, value) in files("asset-list-filtered")? {
            let creator = value
                .get("creator")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let symbol = value
                .get("symbol")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let answer = value
                .get("answer")
                .cloned()
                .ok_or("a filtered list holds an \"answer\"")?;
            answers.asset_list_filtered.push((creator, symbol, answer));
        }
        let funded = head.get("funded").and_then(Value::as_bool) == Some(true)
            || head
                .get("limits")
                .and_then(Value::as_array)
                .is_some_and(|l| l.iter().any(|x| x.as_str() == Some(FUNDED_LIMIT)));
        let supply = match head.get("supply") {
            None | Some(Value::Null) => None,
            Some(value) => Some(Supply::from_json(value)?),
        };
        Ok(Directory {
            corpus: Corpus {
                hrp,
                every_holder: head
                    .get("everyHolder")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                funded,
                supply,
                answers,
            },
            setup: head.get("setup").cloned().unwrap_or_else(|| json!([])),
            blocks: head.get("blocks").cloned().unwrap_or_else(|| json!([])),
            milestones: head.get("milestones").cloned(),
            params: head.get("params").cloned(),
        })
    }
}

/// The arguments of `difftest ac-api`.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    ac: Option<String>,
    corpus: Option<String>,
    model_dir: Option<String>,
    signatures: Signatures,
}

/// Read the arguments; `None` for one that is unknown, has no value, or names no signature mode.
fn parse_options(args: Vec<String>) -> Option<Options> {
    let mut options = Options {
        ac: None,
        corpus: None,
        model_dir: None,
        signatures: Signatures::default(),
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ac" => options.ac = args.next(),
            "--corpus" => options.corpus = args.next(),
            "--model" => options.model_dir = args.next(),
            "--signatures" => options.signatures = Signatures::parse(&args.next()?)?,
            _ => return None,
        }
    }
    Some(options)
}

/// `difftest ac-api --ac N --corpus DIR [--model DIR] [--signatures verified|recorded]`: judge the
/// corpus directory against the model; the table of routes, the answers compared and the
/// differences, and the exit status 0 only when something was compared and nothing differed. The
/// signatures are taken as recorded unless `--signatures verified` sends them to the production
/// verifier.
pub fn main(args: Vec<String>) -> std::process::ExitCode {
    use std::process::ExitCode;
    let usage =
        "usage: difftest ac-api --ac N --corpus DIR [--model DIR] [--signatures verified|recorded]";
    let Some(Options {
        ac,
        corpus,
        model_dir,
        signatures,
    }) = parse_options(args)
    else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    let (Some(ac), Some(corpus)) = (ac, corpus) else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    if !["1", "2", "3", "4"].contains(&ac.as_str()) {
        eprintln!("ac-api: AC is 1, 2, 3 or 4, not {ac:?}");
        return ExitCode::from(2);
    }
    let run = || -> Res<(Report, Option<u64>)> {
        let directory = Directory::load(Path::new(&corpus))?;
        let dir = model_dir
            .map(std::path::PathBuf::from)
            .unwrap_or_else(crate::model::python::default_dir);
        let mut views = PythonViews::replay_signed(
            &dir,
            &directory.setup,
            &directory.blocks,
            directory.milestones.as_ref(),
            directory.params.as_ref(),
            signatures,
        )?;
        let report = judge(&directory.corpus, &mut views)?;
        Ok((report, views.verified_signatures()))
    };
    match run() {
        Ok((report, verified)) => {
            print!("{}", report.table());
            for note in &report.notes {
                println!("ac-api: {note}");
            }
            if let Some(count) = verified {
                println!("ac-api: signatures: {count} judged by the production verifier");
            }
            if report.passes() {
                println!(
                    "ac-api: AC={ac}: 0 differences over {} answers",
                    report.compared()
                );
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "ac-api: AC={ac}: {} differences, {} answers compared",
                    report.differences(),
                    report.compared()
                );
                ExitCode::FAILURE
            }
        }
        Err(message) => {
            eprintln!("ac-api: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HRP: Hrp = Hrp::Tice;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_signature_mode_is_recorded_unless_the_row_asks_for_verified() {
        let base = ["--ac", "2", "--corpus", "c"];
        let default = parse_options(args(&base)).unwrap();
        assert_eq!(default.signatures, Signatures::Recorded);
        let mut with = base.to_vec();
        with.extend(["--signatures", "recorded"]);
        assert_eq!(parse_options(args(&with)).unwrap(), default);
        with[4..].copy_from_slice(&["--signatures", "verified"]);
        let verified = parse_options(args(&with)).unwrap();
        assert_eq!(verified.signatures, Signatures::Verified);
        assert_eq!(
            (verified.ac.as_deref(), verified.corpus.as_deref()),
            (Some("2"), Some("c"))
        );
    }

    #[test]
    fn an_unknown_signature_mode_or_a_missing_value_is_refused() {
        assert!(parse_options(args(&["--signatures", "provider"])).is_none());
        assert!(parse_options(args(&["--signatures"])).is_none());
        assert!(parse_options(args(&["--bogus"])).is_none());
    }

    #[test]
    fn the_modes_name_what_the_model_is_asked() {
        assert_eq!(Signatures::default().request(), "recorded");
        assert_eq!(Signatures::Verified.request(), "verified");
    }

    #[test]
    fn a_verify_call_is_answered_by_the_production_verifier_and_any_other_call_is_a_fault() {
        let wrong = json!({ "key": "00", "message": "00", "signature": "00" });
        assert_eq!(answer_call("verify", &wrong), Ok(json!({ "ok": false })));
        assert!(answer_call("sign", &json!({})).is_err());
    }

    fn address(n: u8) -> (String, String) {
        let bytes = [n; 32];
        (
            heartwood_primitives::hex::encode(&bytes),
            Address::from_bytes(bytes).to_text(HRP),
        )
    }

    fn asset_id() -> String {
        "ab".repeat(32)
    }

    /// The model's view of an asset made by account 1, and the API's answer for it.
    fn pair() -> (Value, Value) {
        let (creator_hex, creator_text) = address(1);
        let (holder_hex, holder_text) = address(2);
        let model = json!({
            "asset_id": asset_id(), "name": "Gold", "symbol": "GLD", "decimals": 2, "supply_policy": "fixed",
            "metadata": { "uri": "https://example.org/g.json", "content_hash": "cd".repeat(32) },
            "authorities": { "asset": { "holder": holder_hex, "pending": null } },
            "supply": { "issued": "1000", "burned": "10", "migrated_out": "5", "hosted": "985", "locked": "0" },
            "created": { "transaction_id": "ee".repeat(32), "height": 4, "creator": creator_hex }
        });
        let api = json!({
            "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": asset_id() } },
            "counters": { "issued": "1000", "burned": "10", "migrated_out": "5", "hosted": "985" },
            "supply": "985", "name": "Gold", "supply_policy": "fixed",
            "metadata": { "uri": "https://example.org/g.json", "content_hash": "cd".repeat(32) },
            "authorities": { "asset": { "holder": holder_text, "pending": null } },
            "locked": "0",
            "created": { "transaction_identifier": { "hash": "ee".repeat(32) }, "height": 4, "creator": creator_text }
        });
        (model, api)
    }

    #[test]
    fn an_asset_view_and_the_answer_of_the_api_agree_member_by_member() {
        let (model, api) = pair();
        assert_eq!(compare_asset(&model, &api, HRP), Vec::<String>::new());
    }

    #[test]
    fn each_differing_member_is_named() {
        let (model, mut api) = pair();
        api["counters"]["burned"] = json!("11");
        api["currency"]["decimals"] = json!(3);
        api["created"]["height"] = json!(5);
        api["authorities"]["asset"] = json!("renounced");
        api["name"] = json!("Silver");
        let lines = compare_asset(&model, &api, HRP);
        for word in [
            "/counters/burned",
            "decimals",
            "/created/height",
            "authority",
            "/name",
        ] {
            assert!(lines.iter().any(|l| l.contains(word)), "{word}: {lines:?}");
        }
        // hosted is no longer issued - burned - migrated_out in the API's own members.
        assert!(
            lines.iter().any(|l| l.contains("is not issued")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_metadata_pointer_the_model_has_not_set_is_null_in_the_api() {
        let (mut model, mut api) = pair();
        model["metadata"] = Value::Null;
        api["metadata"] = Value::Null;
        assert!(compare_asset(&model, &api, HRP).is_empty());
        api["metadata"] = json!({ "uri": "x", "content_hash": "y" });
        assert!(!compare_asset(&model, &api, HRP).is_empty());
    }

    struct Canned {
        assets: BTreeMap<String, Value>,
        exits: BTreeMap<String, Value>,
        wallets: BTreeMap<String, Value>,
        decodes: BTreeMap<String, Value>,
        blocks: BTreeMap<u64, Value>,
    }

    impl ModelViews for Canned {
        fn asset(&mut self, id: &str) -> Res<Option<Value>> {
            Ok(self.assets.get(id).cloned())
        }
        fn asset_list(&mut self, creator: Option<&str>, _: Option<&str>) -> Res<Value> {
            let rows: Vec<Value> = self
                .assets
                .values()
                .filter(|v| {
                    creator.is_none_or(|c| {
                        v.pointer("/created/creator").and_then(Value::as_str) == Some(c)
                    })
                })
                .cloned()
                .collect();
            Ok(json!({ "total_count": rows.len(), "offset": 0, "assets": rows }))
        }
        fn exits(&mut self, id: &str) -> Res<Option<Value>> {
            Ok(self.exits.get(id).cloned())
        }
        fn wallet(&mut self, address: &str) -> Res<Value> {
            Ok(self
                .wallets
                .get(address)
                .cloned()
                .unwrap_or(json!({ "balances": [] })))
        }
        fn decode(&mut self, hex: &str) -> Res<Value> {
            Ok(self.decodes.get(hex).cloned().unwrap_or(Value::Null))
        }
        fn block(&mut self, height: u64) -> Res<Option<Value>> {
            Ok(self.blocks.get(&height).cloned())
        }
    }

    fn corpus_and_model() -> (Corpus, Canned) {
        let (model_asset, api_asset) = pair();
        let (holder_hex, holder_text) = address(2);
        let (sender_hex, sender_text) = address(3);
        let id = asset_id();
        let memo_hex: String = "dest".bytes().map(|b| format!("{b:02x}")).collect();
        let exits_model = json!({
            "asset_id": id, "migrated_out": "5", "count": 1, "note": "the chain does not check the memo or the destination",
            "exits": [ { "transaction_id": "11".repeat(32), "height": 7, "sender": sender_hex, "amount": "5",
                         "memo": { "text": "dest", "hex": memo_hex } } ]
        });
        let exits_api = json!({
            "asset_id": id, "migrated_out": "5", "total_count": 1, "note": "the chain does not check the memo or the destination",
            "exits": [ { "transaction_identifier": { "hash": "11".repeat(32) }, "height": 7, "sender": sender_text, "amount": "5",
                         "memo": { "text": "dest", "hex": memo_hex } } ]
        });
        let wallet = json!({ "balances": [ { "asset_id": id, "balance": "985" }, { "asset_id": ROOT_ID, "balance": "7" } ] });
        let balances = json!({ "account_balances": [ { "balance_type": "spendable", "balances": [
            { "value": "7", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": ROOT_ID } } },
            { "value": "985", "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": id } } } ], "metadata": {} } ] });
        let tx = "ff".repeat(32);
        let exit_tx_api = json!({
            "raw": "0a0b",
            "block_identifier": { "index": 7, "hash": "00" },
            "transaction": {
                "operations": [
                    { "type": "ASSET_EXIT", "account": { "address": sender_text }, "amount": { "value": "-5", "currency": { "metadata": { "asset_id": id } } } },
                    { "type": "FEE", "account": { "address": sender_text }, "amount": { "value": "-1", "currency": { "metadata": { "asset_id": ROOT_ID } } } }
                ],
                "metadata": { "type_name": "ASSET_EXIT", "sender": sender_text, "memo": "dest", "body": { "asset_id": id, "amount": "5" } }
            }
        });
        let exit_decoded = json!({
            "kind": "asset_exit", "txid": tx,
            "body": { "asset": id, "amount": "5" }
        });
        let mut changes = serde_json::Map::new();
        changes.insert(id.clone(), json!("-5"));
        changes.insert(ROOT_ID.to_owned(), json!("-1"));
        let mut by_account = serde_json::Map::new();
        by_account.insert(sender_hex.clone(), Value::Object(changes));
        let block = json!({ "height": 7, "transactions": [ {
            "transaction_id": tx, "kind": "asset_exit", "fee": "1",
            "balance_changes": by_account } ] });
        let mut answers = Answers::default();
        answers
            .asset
            .insert(id.clone(), json!({ "asset": api_asset.clone() }));
        answers.asset_list = Some(json!({ "total_count": 1, "assets": [ api_asset ] }));
        answers.exits.insert(id.clone(), exits_api);
        answers.balances.insert(holder_text, balances);
        answers.transaction.insert(tx.clone(), exit_tx_api);
        let _ = holder_hex.clone();
        let canned = Canned {
            assets: BTreeMap::from([(id.clone(), model_asset)]),
            exits: BTreeMap::from([(id.clone(), exits_model)]),
            wallets: BTreeMap::from([(holder_hex, wallet)]),
            decodes: BTreeMap::from([("0a0b".to_owned(), exit_decoded)]),
            blocks: BTreeMap::from([(7, block)]),
        };
        (
            Corpus {
                hrp: HRP,
                every_holder: false,
                funded: false,
                supply: None,
                answers,
            },
            canned,
        )
    }

    #[test]
    fn a_corpus_that_agrees_everywhere_passes_and_prints_its_counts() {
        let (corpus, mut model) = corpus_and_model();
        let report = judge(&corpus, &mut model).unwrap();
        assert!(report.passes(), "{}", report.table());
        let counts: Vec<(&str, usize)> =
            report.routes.iter().map(|(r, c)| (*r, c.answers)).collect();
        assert_eq!(
            counts,
            [
                ("/account/all-balances", 1),
                ("/asset", 1),
                ("/asset/exits", 1),
                ("/asset/list", 1),
                ("/block/transaction", 1)
            ]
        );
        assert!(
            report.table().ends_with("total\t5\t0\n"),
            "{}",
            report.table()
        );
    }

    #[test]
    fn a_differing_member_fails_the_target_and_is_named_in_the_table() {
        let (mut corpus, mut model) = corpus_and_model();
        let id = asset_id();
        let mut answer = corpus.answers.exits.get(&id).unwrap().clone();
        answer["exits"][0]["memo"]["text"] = json!("elsewhere");
        corpus.answers.exits.insert(id, answer);
        let report = judge(&corpus, &mut model).unwrap();
        assert!(!report.passes());
        assert_eq!(report.differences(), 1);
        assert!(
            report.table().contains("DIFFERENCE\t/asset/exits"),
            "{}",
            report.table()
        );
    }

    #[test]
    fn a_missing_answer_an_unknown_asset_and_a_wrong_balance_are_differences() {
        let (mut corpus, mut model) = corpus_and_model();
        corpus
            .answers
            .asset
            .insert("cd".repeat(32), json!({ "asset": pair().1 }));
        let (_, holder_text) = address(2);
        let mut balances = corpus.answers.balances[&holder_text].clone();
        balances["account_balances"][0]["balances"][1]["value"] = json!("984");
        corpus.answers.balances.insert(holder_text, balances);
        let report = judge(&corpus, &mut model).unwrap();
        assert!(report.differences() >= 2, "{}", report.table());
        assert!(report.table().contains("the model has no such asset"));
        assert!(report.table().contains("/account/all-balances"));
    }

    #[test]
    fn an_empty_corpus_never_passes() {
        let corpus = Corpus {
            hrp: HRP,
            every_holder: false,
            funded: false,
            supply: None,
            answers: Answers::default(),
        };
        let (_, mut model) = corpus_and_model();
        let report = judge(&corpus, &mut model).unwrap();
        assert_eq!(report.compared(), 0);
        assert!(!report.passes());
    }

    #[test]
    fn the_operations_must_sum_to_the_models_changes_and_the_kind_must_agree() {
        let (mut corpus, mut model) = corpus_and_model();
        let tx = "ff".repeat(32);
        let mut answer = corpus.answers.transaction[&tx].clone();
        answer["transaction"]["operations"][0]["amount"]["value"] = json!("-4");
        corpus.answers.transaction.insert(tx.clone(), answer);
        let report = judge(&corpus, &mut model).unwrap();
        assert!(
            report.table().contains("the operations sum to"),
            "{}",
            report.table()
        );
        let (mut corpus, mut model) = corpus_and_model();
        let mut answer = corpus.answers.transaction[&tx].clone();
        answer["transaction"]["metadata"]["type_name"] = json!("BURN");
        corpus.answers.transaction.insert(tx, answer);
        let report = judge(&corpus, &mut model).unwrap();
        assert!(
            report.table().contains("the model decodes"),
            "{}",
            report.table()
        );
    }

    /// A funded live corpus whose ROOT answer carries the spec's counters of the worked example of
    /// `economics.md`, with the model holding the collector's funding instead.
    fn funded_root() -> (Corpus, Canned) {
        use crate::ac_supply::{BlockSupply, FEE_BASIS_POINTS};
        let model_root = json!({
            "asset_id": ROOT_ID, "name": "ROOT", "symbol": "ROOT", "decimals": 18, "supply_policy": "fixed",
            "supply": { "issued": "5000000000000000000000000000", "burned": "7",
                        "migrated_out": "0", "hosted": "4999999999999999999999999993", "locked": "0" }
        });
        let api_root = json!({
            "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": ROOT_ID } },
            "counters": { "issued": "100000001900000000000000000", "burned": "20000000001800000",
                          "migrated_out": "0", "hosted": "100000001879999999998200000" },
            "supply": "100000001879999999998200000", "name": "ROOT", "supply_policy": "fixed", "locked": "0"
        });
        let supply = Supply {
            fee_basis_points: FEE_BASIS_POINTS,
            genesis_issue: 100_000_000_000_000_000_000_000_000,
            blocks: vec![BlockSupply {
                height: 2,
                reward: 1_900_000_000_000_000_000,
                total_fee: 2_000_002,
                tx_fees: vec![1_000_001, 1_000_001, 0],
                root_burns: vec![20_000_000_000_000_000],
                ..BlockSupply::default()
            }],
        };
        let mut answers = Answers::default();
        answers
            .asset
            .insert(ROOT_ID.to_owned(), json!({ "asset": api_root }));
        let canned = Canned {
            assets: BTreeMap::from([(ROOT_ID.to_owned(), model_root)]),
            exits: BTreeMap::new(),
            wallets: BTreeMap::new(),
            decodes: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        (
            Corpus {
                hrp: HRP,
                every_holder: false,
                funded: true,
                supply: Some(supply),
                answers,
            },
            canned,
        )
    }

    #[test]
    fn on_a_funded_corpus_root_s_counters_are_the_spec_s_recomputation_not_the_model_s_funding() {
        let (corpus, mut model) = funded_root();
        let report = judge(&corpus, &mut model).unwrap();
        assert!(report.passes(), "{}", report.table());
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("issued 100000001900000000000000000")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn a_funded_corpus_names_each_root_counter_the_node_gets_wrong() {
        let (mut corpus, mut model) = funded_root();
        let mut answer = corpus.answers.asset[ROOT_ID].clone();
        answer["asset"]["counters"]["burned"] = json!("20000000001800001");
        answer["asset"]["supply"] = json!("1");
        corpus.answers.asset.insert(ROOT_ID.to_owned(), answer);
        let report = judge(&corpus, &mut model).unwrap();
        let table = report.table();
        assert_eq!(report.differences(), 2, "{table}");
        assert!(table.contains("/counters/burned") && table.contains("the spec's recomputation"));
        assert!(table.contains("DIFFERENCE\t/asset\tasset 0000"));
        assert!(table.contains(" /supply is Some(\"1\")"), "{table}");
    }

    #[test]
    fn a_funded_corpus_without_a_supply_record_or_a_root_answer_does_not_pass() {
        let (mut corpus, mut model) = funded_root();
        corpus.supply = None;
        let report = judge(&corpus, &mut model).unwrap();
        assert!(!report.passes());
        assert!(report.table().contains("holds no supply record"));
        let (mut corpus, mut model) = funded_root();
        corpus.answers.asset.clear();
        corpus
            .answers
            .asset
            .insert("cd".repeat(32), json!({ "asset": pair().1 }));
        let report = judge(&corpus, &mut model).unwrap();
        assert!(report.table().contains("holds no answer for ROOT"));
    }

    #[test]
    fn a_record_that_contradicts_the_spec_is_a_difference_and_a_plain_corpus_still_compares_with_the_model()
     {
        let (mut corpus, mut model) = funded_root();
        if let Some(supply) = &mut corpus.supply {
            supply.blocks[0].total_fee = 9;
        }
        let report = judge(&corpus, &mut model).unwrap();
        assert!(
            report.table().contains("ROOT supply record: height 2"),
            "{}",
            report.table()
        );
        // The same answers on a corpus that is not funded are compared with the model's ROOT.
        let (mut corpus, mut model) = funded_root();
        corpus.funded = false;
        corpus.supply = None;
        let report = judge(&corpus, &mut model).unwrap();
        assert_eq!(report.differences(), 4, "{}", report.table());
        assert!(report.table().contains("the model says"));
    }

    #[test]
    fn the_collector_s_limit_line_marks_a_corpus_as_funded_for_the_corpora_written_before_the_member()
     {
        let dir = std::env::temp_dir().join(format!("ac-api-funded-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let write = |head: Value| {
            fs::write(dir.join("corpus.json"), head.to_string()).unwrap();
            Directory::load(&dir).unwrap().corpus
        };
        let old = write(json!({ "hrp": "tice", "limits": ["x", FUNDED_LIMIT] }));
        assert!(old.funded && old.supply.is_none());
        let new = write(json!({ "hrp": "tice", "funded": true }));
        assert!(new.funded);
        let gate = write(json!({ "hrp": "tice" }));
        assert!(!gate.funded);
        let with = write(json!({ "hrp": "tice", "funded": true, "supply":
            { "genesis_issue": "5", "blocks": [] } }));
        assert_eq!(with.supply.unwrap().genesis_issue, 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn where_the_corpus_lists_every_holder_the_balances_and_the_locked_make_hosted() {
        let (mut corpus, mut model) = corpus_and_model();
        corpus.every_holder = true;
        let report = judge(&corpus, &mut model).unwrap();
        assert!(report.passes(), "{}", report.table());
        // One unit missing from the holders' balances.
        let (_, holder_text) = address(2);
        let mut balances = corpus.answers.balances[&holder_text].clone();
        balances["account_balances"][0]["balances"][1]["value"] = json!("984");
        corpus.answers.balances.insert(holder_text, balances);
        let (_, canned) = corpus_and_model();
        let mut model = canned;
        let report = judge(&corpus, &mut model).unwrap();
        assert!(
            report.table().contains("are not hosted"),
            "{}",
            report.table()
        );
    }
}
