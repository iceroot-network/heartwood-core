//! The measurement corpus against the real pipeline (`tests/measure/README.md`).
//!
//! Each file of the corpus is a scripted chain of valid operations with the figures that
//! `idref.measure` gives for it at each as-of block. Here the script is replayed over production
//! keys: the builders make every transaction, the producers sign every block, the block processor
//! judges them, and the indexer's observer (the code the indexer process runs on its node thread)
//! saves each applied block into a real index file. At each as-of block the routes of the
//! measurements are asked and every figure is compared with the reference's, to the base unit. The
//! chain itself is checked against the corpus first: the digest of its blocks (height, time,
//! producer and forger payout) must be the one the reference computed.
//!
//! The blocks and transactions are the ones the rules make; nothing here changes a byte.

mod measure_chain;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, hex};
use measure_chain::{EPOCH, HRP, Node, Script, World};
use serde_json::{Value, json};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

fn corpus_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/measure")
        .join(format!("{name}.jsonl"))
}

/// The differences found, with where.
#[derive(Default)]
struct Differences(Vec<String>);

impl Differences {
    fn same(&mut self, what: &str, got: &Value, want: &Value) {
        if got != want {
            self.0.push(format!(
                "{what}\n   got:  {}\n   want: {}",
                short(&got.to_string()),
                short(&want.to_string())
            ));
        }
    }
}

fn short(text: &str) -> String {
    if text.len() > 900 {
        format!("{}...", text.chars().take(900).collect::<String>())
    } else {
        text.to_owned()
    }
}

/// An object without the keys named and without the null members.
fn trimmed(value: &Value, drop: &[&str]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, member)| !drop.contains(&key.as_str()) && !member.is_null())
                .map(|(key, member)| (key.clone(), trimmed(member, drop)))
                .collect(),
        ),
        Value::Array(list) => Value::Array(list.iter().map(|m| trimmed(m, drop)).collect()),
        other => other.clone(),
    }
}

struct Names {
    labels: BTreeMap<String, String>,
}

impl Names {
    fn of(world: &World) -> Names {
        Names {
            labels: world
                .labels
                .iter()
                .map(|(address, label)| (Address::from_bytes(*address).to_text(HRP), label.clone()))
                .collect(),
        }
    }

    fn label(&self, address: &str) -> Value {
        Value::from(
            self.labels
                .get(address)
                .cloned()
                .unwrap_or_else(|| address.to_owned()),
        )
    }
}

/// All the intervals of the validator, oldest first, as the reference writes them (without the
/// voters' lines), and for each voter label its lines.
fn intervals_of(node: &Node, name: &str, extra: Value) -> Vec<Value> {
    let mut all: Vec<Value> = Vec::new();
    let mut offset = 0_u64;
    loop {
        let mut request =
            json!({ "validator_identifier": { "name": name }, "offset": offset, "limit": 100 });
        request
            .as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        let answer = node.ask("/validator/sharing", request);
        let page = answer["intervals"].as_array().expect("intervals").clone();
        for interval in page {
            all.push(interval);
        }
        match answer["next_offset"].as_u64() {
            Some(next) => offset = next,
            None => break,
        }
    }
    all.reverse();
    all
}

/// Where a comparison reads: the words that describe it, and the block it names (none: the tip).
struct Place<'a> {
    text: &'a str,
    block: Option<u32>,
}

/// A request that names the block it is read at, when one is given.
fn at_block(mut request: Value, block: Option<u32>) -> Value {
    if let Some(height) = block {
        request["block_identifier"] = json!({ "index": height });
    }
    request
}

fn with_label(names: &Names, interval: &Value) -> Value {
    let mut shown = trimmed(interval, &["start_ms", "end_ms", "voter"]);
    let address = shown["terms"]["payout_address"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    shown["terms"]["payout_address"] = names.label(&address);
    shown
}

fn zero_line() -> Value {
    json!({ "credited": "0", "expected": "0", "shortfall": "0" })
}

/// What a comparison reads from: the replayed index, its world and the names of its accounts.
struct Cx<'a> {
    node: &'a Node,
    world: &'a World,
    names: &'a Names,
}

fn compare_sharing(
    cx: &Cx<'_>,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    at: &str,
) {
    let (node, world, names) = (cx.node, cx.world, cx.names);

    let got = intervals_of(node, name, json!({}));
    let wanted = want["intervals"].as_array().expect("intervals");
    let shown: Vec<Value> = got.iter().map(|i| with_label(names, i)).collect();
    let wanted_plain: Vec<Value> = wanted.iter().map(|i| trimmed(i, &["voters"])).collect();
    diffs.same(
        &format!("{at} {label} intervals"),
        &Value::Array(shown),
        &Value::Array(wanted_plain),
    );
    // the summary
    let answer = node.ask(
        "/validator/sharing",
        json!({ "validator_identifier": { "name": name }, "limit": 1 }),
    );
    diffs.same(
        &format!("{at} {label} summary"),
        &trimmed(&answer["summary"], &[]),
        &want["summary"],
    );
    for days in [30_u64, 90, 365] {
        let answer = node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": { "name": name }, "window_days": days, "limit": 1 }),
        );
        diffs.same(
            &format!("{at} {label} window {days}"),
            &trimmed(&answer["summary"], &[]),
            &want["windows"][days.to_string()],
        );
    }
    // each voter's lines
    for voter in world.actors.keys() {
        let is_validator = voter.len() > 1
            && voter.starts_with('v')
            && voter[1..].bytes().all(|b| b.is_ascii_digit());
        if is_validator || voter == "sink" {
            continue;
        }
        let address = Address::from_bytes(*world.actors[voter].address.as_bytes()).to_text(HRP);
        let lines = intervals_of(node, name, json!({ "voter": address }));
        let mut expected_sum = (0_u128, 0_u128);
        for (at_index, interval) in lines.iter().enumerate() {
            let want_line = wanted[at_index]["voters"]
                .get(voter)
                .cloned()
                .unwrap_or_else(zero_line);
            diffs.same(
                &format!("{at} {label} interval {at_index} voter {voter}"),
                &interval["voter"],
                &want_line,
            );
            if want["intervals"][at_index]["state"] == "closed" {
                expected_sum.0 += want_line["expected"]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .unwrap_or(0);
                expected_sum.1 += want_line["credited"]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .unwrap_or(0);
            }
        }
        let answer = node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": { "name": name }, "voter": address, "limit": 1 }),
        );
        diffs.same(
            &format!("{at} {label} summary of voter {voter}"),
            &answer["summary"]["voter"],
            &json!({
                "expected": expected_sum.0.to_string(),
                "credited": expected_sum.1.to_string(),
                "shortfall": (expected_sum.0 - expected_sum.1).to_string(),
            }),
        );
    }
}

/// The intervals, the summary and the windows read with the block named: the answers of the chain
/// as it stood at that block, whatever the index holds beyond it.
fn compare_sharing_at(
    cx: &Cx<'_>,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    at: &str,
    height: u32,
) {
    let (node, names) = (cx.node, cx.names);
    let got = intervals_of(node, name, at_block(json!({}), Some(height)));
    let shown: Vec<Value> = got.iter().map(|i| with_label(names, i)).collect();
    let wanted: Vec<Value> = want["intervals"]
        .as_array()
        .expect("intervals")
        .iter()
        .map(|i| trimmed(i, &["voters"]))
        .collect();
    diffs.same(
        &format!("{at} {label} intervals"),
        &Value::Array(shown),
        &Value::Array(wanted),
    );
    let answer = node.ask(
        "/validator/sharing",
        at_block(
            json!({ "validator_identifier": { "name": name }, "limit": 1 }),
            Some(height),
        ),
    );
    diffs.same(
        &format!("{at} {label} summary"),
        &trimmed(&answer["summary"], &[]),
        &want["summary"],
    );
    for days in [30_u64, 90, 365] {
        let answer = node.ask(
            "/validator/sharing",
            at_block(
                json!({ "validator_identifier": { "name": name }, "window_days": days, "limit": 1 }),
                Some(height),
            ),
        );
        diffs.same(
            &format!("{at} {label} window {days}"),
            &trimmed(&answer["summary"], &[]),
            &want["windows"][days.to_string()],
        );
    }
}

fn entry_plain(names: &Names, entry: &Value, epoch: u64) -> Value {
    let mut out = trimmed(
        entry,
        &[
            "block_identifier",
            "timestamp",
            "transaction_identifier",
            "effective_from_ms",
        ],
    );
    out["height"] = entry["block_identifier"]["index"].clone();
    let seconds = entry["timestamp"].as_u64().unwrap_or(0) / 1000 - epoch;
    out["time_seconds"] = Value::from(seconds);
    if let Some(address) = entry["payout_address"].as_str() {
        out["payout_address"] = names.label(address);
    }
    out
}

fn compare_terms(
    node: &Node,
    names: &Names,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    place: &Place<'_>,
) {
    let at = place.text;
    let answer = node.ask(
        "/validator/terms",
        at_block(
            json!({ "validator_identifier": { "name": name } }),
            place.block,
        ),
    );
    let got: Vec<Value> = answer["terms"]
        .as_array()
        .expect("terms")
        .iter()
        .map(|entry| entry_plain(names, entry, EPOCH))
        .collect();
    diffs.same(
        &format!("{at} {label} terms"),
        &Value::Array(got),
        &want["terms"],
    );
    let in_force = answer
        .get("in_force")
        .map_or(Value::Null, |entry| entry_plain(names, entry, EPOCH));
    diffs.same(
        &format!("{at} {label} in_force"),
        &in_force,
        &want["in_force"],
    );
}

fn compare_declarations(
    node: &Node,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    place: &Place<'_>,
) {
    let at = place.text;
    let answer = node.ask(
        "/validator/declarations",
        at_block(
            json!({ "validator_identifier": { "name": name } }),
            place.block,
        ),
    );
    let plain = |entry: &Value| -> Value {
        let mut out = trimmed(
            entry,
            &["block_identifier", "timestamp", "transaction_identifier"],
        );
        out["height"] = entry["block_identifier"]["index"].clone();
        out["time_seconds"] = Value::from(entry["timestamp"].as_u64().unwrap_or(0) / 1000 - EPOCH);
        out
    };
    let got: Vec<Value> = answer["declarations"]
        .as_array()
        .expect("declarations")
        .iter()
        .map(plain)
        .collect();
    let want_all: Vec<Value> = want["declarations"]["all"]
        .as_array()
        .expect("all")
        .iter()
        .map(|entry| trimmed(entry, &["position"]))
        .collect();
    diffs.same(
        &format!("{at} {label} declarations"),
        &Value::Array(got),
        &Value::Array(want_all),
    );
    let current = answer.get("current").map_or(Value::Null, plain);
    let want_current = if want["declarations"]["current"].is_null() {
        Value::Null
    } else {
        trimmed(&want["declarations"]["current"], &["position"])
    };
    diffs.same(
        &format!("{at} {label} current declaration"),
        &current,
        &want_current,
    );
}

fn compare_block_reads(
    node: &Node,
    label: &str,
    name: &str,
    want: &Value,
    block: Option<u32>,
    diffs: &mut Differences,
    at: &str,
) {
    let mut extra = json!({ "validator_identifier": { "name": name } });
    let mut plain = json!({});
    if let Some(height) = block {
        extra["block_identifier"] = json!({ "index": height });
        plain["block_identifier"] = json!({ "index": height });
    }
    let funding = node.ask("/validator/funding", extra.clone());
    diffs.same(
        &format!("{at} {label} funding"),
        &funding["funding"],
        &want["funding"],
    );
    let reliability = node.ask("/validator/reliability", extra);
    diffs.same(
        &format!("{at} {label} reliability"),
        &trimmed(&reliability["windows"], &[]),
        &trimmed(&want["reliability"], &[]),
    );
    let mut request = plain;
    request["limit"] = Value::from(100);
    let snapshot = node.ask("/validator/snapshot", request);
    let record = snapshot["validators"]
        .as_array()
        .expect("validators")
        .iter()
        .find(|record| record["name"] == name)
        .cloned()
        .unwrap_or(Value::Null);
    diffs.same(
        &format!("{at} {label} snapshot record"),
        &trimmed(&record, &["name", "address", "registration_height"]),
        &want["snapshot_record"],
    );
}

fn check_asof(
    node: &Node,
    world: &World,
    names: &Names,
    meta: &Value,
    asof: &Value,
    diffs: &mut Differences,
) {
    let at = format!("as of {} (height {})", asof["time"], asof["height"]);
    for label in meta["reported"].as_array().expect("reported") {
        let label = label.as_str().expect("a label");
        let name = meta["validators"][label].as_str().expect("a name");
        let want = &asof["validators"][label];
        let place = Place {
            text: &at,
            block: None,
        };
        compare_terms(node, names, label, name, want, diffs, &place);
        compare_declarations(node, label, name, want, diffs, &place);
        compare_sharing(&Cx { node, world, names }, label, name, want, diffs, &at);
        compare_block_reads(node, label, name, want, None, diffs, &at);
    }
}

fn read_corpus(name: &str) -> (Value, Value, Vec<Value>) {
    let text = std::fs::read_to_string(corpus_file(name)).expect("the corpus file");
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().expect("meta")).expect("JSON");
    let script: Value = serde_json::from_str(lines.next().expect("script")).expect("JSON");
    let asof: Vec<Value> = lines
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON")["asof"].clone())
        .collect();
    (meta["meta"].clone(), script["script"].clone(), asof)
}

/// Replay the chain `name` into an index, asking the measurements at each as-of block. Returns
/// the node, the world and the corpus pieces.
fn replay(name: &str, diffs: &mut Differences) -> (Node, World, Value, Vec<Value>) {
    let (meta, script, asof) = read_corpus(name);
    let mut world = World::new(Script::read(&script), &vectors());
    let mut node = Node::new(&world, "corpus");
    let names = Names::of(&world);
    let mut run = measure_chain::Run::new(&world);
    node.observer.restarted(&run.state);
    assert_eq!(node.health.failure(), None);
    let mut digest = String::new();
    let wanted: BTreeMap<u64, Value> = asof
        .iter()
        .map(|record| (record["height"].as_u64().expect("a height"), record.clone()))
        .collect();
    if let Some(record) = wanted.get(&1) {
        check_asof(&node, &world, &names, &meta, record, diffs);
    }
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
        let economics = &made.processed.applied.economics;
        let producer = world
            .labels
            .get(economics.producer.as_bytes())
            .cloned()
            .expect("a validator");
        digest.push_str(&format!(
            "{} {} {} {}\n",
            run.state.height(),
            made.time,
            producer,
            economics.forger_payout.units()
        ));
        if let Some(record) = wanted.get(&u64::from(run.state.height())) {
            check_asof(&node, &world, &names, &meta, record, diffs);
        }
    }
    assert!(
        run.events_done(),
        "{name}: events after the end of the chain"
    );
    assert_eq!(
        hex::encode(&sha256(digest.as_bytes())),
        meta["block_digest"].as_str().expect("a digest"),
        "{name}: the blocks are not the ones the reference measured"
    );
    assert_eq!(
        u64::from(run.state.height()),
        meta["tip_height"].as_u64().expect("tip")
    );
    (node, world, meta, asof)
}

fn run(name: &str) {
    let mut diffs = Differences::default();
    let (node, world, meta, asof) = replay(name, &mut diffs);
    let names = Names::of(&world);
    let cx = Cx {
        node: &node,
        world: &world,
        names: &names,
    };
    // the same figures read afterwards, with the block named (terms, declarations, sharing,
    // funding, reliability, snapshot)
    for record in &asof {
        let height = u32::try_from(record["height"].as_u64().expect("a height")).expect("u32");
        for label in meta["reported"].as_array().expect("reported") {
            let label = label.as_str().expect("a label");
            let name = meta["validators"][label].as_str().expect("a name");
            let want = &record["validators"][label];
            let at = format!("later, as of height {height}");
            let place = Place {
                text: &at,
                block: Some(height),
            };
            compare_terms(&node, &names, label, name, want, &mut diffs, &place);
            compare_declarations(&node, label, name, want, &mut diffs, &place);
            compare_sharing_at(&cx, label, name, want, &mut diffs, &at, height);
            compare_block_reads(&node, label, name, want, Some(height), &mut diffs, &at);
        }
    }
    assert!(
        diffs.0.is_empty(),
        "{name}: {} figures differ:\n{}",
        diffs.0.len(),
        diffs
            .0
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

macro_rules! chains {
    ($($test:ident => $name:expr),* $(,)?) => {
        $(
            #[test]
            fn $test() {
                run($name);
            }
        )*

        const NAMES: &[&str] = &[$($name),*];
    };
}

chains! {
    busy_blocks => "busy-blocks",
    daily_basic => "daily-basic",
    daily_to_weekly => "daily-to-weekly",
    declarations_memos => "declarations-memos",
    donations => "donations",
    funding_timing => "funding-timing",
    late_joiner => "late-joiner",
    never_paid => "never-paid",
    no_voters => "no-voters",
    non_voters => "non-voters",
    overlap_spill => "overlap-spill",
    own_wallets => "own-wallets",
    partial_payouts => "partial-payouts",
    payout_switch => "payout-switch",
    reliability_windows => "reliability-windows",
    resigned_validators => "resigned-validators",
    short_history => "short-history",
    sparse_snapshots => "sparse-snapshots",
    superseded_weekly => "superseded-weekly",
    terms_change_daily => "terms-change-daily",
    threshold_whale => "threshold-whale",
    two_validators => "two-validators",
    validator_down => "validator-down",
    weekly_basic => "weekly-basic",
    weekly_overlap => "weekly-overlap",
    weekly_to_daily => "weekly-to-daily",
    shared_payout => "shared-payout",
    one_unit_voter => "one-unit-voter",
    late_declaration => "late-declaration",
    weights_move => "weights-move",
    window_edges => "window-edges",
    window_thirty_days => "window-thirty-days",
}

#[test]
fn every_file_of_the_corpus_is_replayed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/measure");
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("the corpus directory")
        .filter_map(|entry| {
            let name = entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            name.strip_suffix(".jsonl").map(str::to_owned)
        })
        .collect();
    found.sort();
    let mut listed: Vec<String> = NAMES.iter().map(|name| (*name).to_owned()).collect();
    listed.sort();
    assert_eq!(found, listed);
    assert!(listed.len() >= 20);
}
