//! The example chain of `docs/spec/api.md` section 4 in a real index file, and the helpers that
//! read the specification's examples out of that file when a test runs and compare an answer with
//! one, field by field. The chain is built from the values of the specification (the genesis
//! transaction's bytes, the header values and the credits of its two blocks).

#![allow(dead_code, unused_imports, clippy::missing_panics_doc)]

use std::path::PathBuf;
use std::sync::Arc;

use crate::support::{BlockSpec, record};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Network};
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::render::rules_in;
use heartwood_indexer::routes::{Context, Reply, Request as Plain, respond};
use heartwood_indexer::{BlockRecord, ChainPin, Index};
use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};

// ---- the specification's examples ---------------------------------------------------------------

pub fn spec_text() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/api.md");
    std::fs::read_to_string(path).expect("docs/spec/api.md")
}

/// The text of the section of `api.md` whose heading begins with `heading`.
pub fn section(text: &str, heading: &str) -> String {
    let start = text
        .find(&format!("\n{heading}"))
        .unwrap_or_else(|| panic!("no section {heading}"));
    let rest = &text[start + 1..];
    let end = rest[heading.len()..]
        .find("\n## ")
        .map(|at| at + heading.len())
        .into_iter()
        .chain(
            rest[heading.len()..]
                .find("\n### ")
                .map(|at| at + heading.len()),
        )
        .min()
        .unwrap_or(rest.len());
    rest[..end].to_owned()
}

/// The `nth` fenced block of `kind` in the section: its text.
pub fn fenced(text: &str, heading: &str, kind: &str, nth: usize) -> String {
    let body = section(text, heading);
    let open = format!("```{kind}\n");
    let mut blocks = Vec::new();
    let mut rest = body.as_str();
    while let Some(at) = rest.find(&open) {
        let after = &rest[at + open.len()..];
        let close = after.find("\n```").expect("a closed block");
        blocks.push(after[..close].to_owned());
        rest = &after[close + 4..];
    }
    blocks
        .get(nth)
        .unwrap_or_else(|| panic!("no {kind} block {nth} in {heading}"))
        .clone()
}

/// The `nth` JSON example of the section.
pub fn example(heading: &str, nth: usize) -> Value {
    let text = spec_text();
    serde_json::from_str(&fenced(&text, heading, "json", nth)).expect("an example that is JSON")
}

/// The first path at which two values differ, or none.
pub fn difference(actual: &Value, expected: &Value, path: &str) -> Option<String> {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => {
            for key in e.keys() {
                if !a.contains_key(key) {
                    return Some(format!("{path}.{key}: missing from the answer"));
                }
            }
            for key in a.keys() {
                if !e.contains_key(key) {
                    return Some(format!("{path}.{key}: not in the example"));
                }
            }
            e.iter()
                .find_map(|(key, value)| difference(&a[key], value, &format!("{path}.{key}")))
        }
        (Value::Array(a), Value::Array(e)) => {
            if a.len() != e.len() {
                return Some(format!(
                    "{path}: {} entries, the example has {}",
                    a.len(),
                    e.len()
                ));
            }
            a.iter()
                .zip(e)
                .enumerate()
                .find_map(|(at, (x, y))| difference(x, y, &format!("{path}[{at}]")))
        }
        _ if actual == expected => None,
        _ => Some(format!("{path}: {actual} where the example has {expected}")),
    }
}

#[track_caller]
pub fn assert_same(actual: &Value, expected: &Value) {
    if let Some(found) = difference(actual, expected, "$") {
        panic!("the answer differs from the example at {found}");
    }
}

pub const DEVNET: &str = "iceroot-devnet";

pub fn example_network() -> Value {
    json!({ "blockchain": "iceroot", "network": DEVNET })
}

pub fn hex_bytes(text: &str) -> Vec<u8> {
    heartwood_primitives::hex::decode(text.trim()).expect("hexadecimal")
}

pub fn address(text: &str) -> Address {
    Address::parse(text, Hrp::Tice).expect("an address of the example network")
}

pub const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
pub const BOB: &str = "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye";

// ---- the example chain --------------------------------------------------------------------------

pub struct Scratch(pub PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The two blocks of the example network of `api.md` section 4 in a real index file.
pub struct Example {
    _scratch: Scratch,
    pub index: Index,
    pub context: Context,
    pub path: PathBuf,
}

/// `with_burn_minimum`: the thirteen keys of the example of 4.4 do not hold `burn.minimumAmount`,
/// which the fees of 4.5 show, so the fees are asked of a chain whose milestone also sets it.
pub fn example_chain(name: &str, with_burn_minimum: bool) -> Example {
    let text = spec_text();
    let dir = std::env::temp_dir().join(format!(
        "heartwood-indexer-example-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let scratch = Scratch(dir);
    let path = scratch.0.join("index.sqlite");
    let mut index = Index::open(&path).expect("an index");

    let configuration = example("### 4.4 ", 0);
    let status = example("### 4.2 ", 0);
    let genesis_hash = status["genesis_block_identifier"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    index
        .pin(&ChainPin {
            chain_id: configuration["chain_id"].as_u64().unwrap(),
            genesis_hash: hex_bytes(&genesis_hash).try_into().unwrap(),
            ceremony_id: hex_bytes(configuration["ceremony_id"].as_str().unwrap())
                .try_into()
                .unwrap(),
        })
        .expect("a pin");
    let network = Network::load(
        &json!({
            "name": DEVNET, "chainId": configuration["chain_id"], "hrp": "tice",
            "genesisHash": genesis_hash, "epoch": configuration["epoch"],
        })
        .to_string(),
    )
    .expect("a network");
    let mut entry = configuration["milestone"].clone();
    entry["height"] = json!(1);
    if with_burn_minimum {
        entry["burn.minimumAmount"] = example("### 4.5 ", 0)["fees"]["burn_minimum"].clone();
    }
    let milestones = Milestones::load(&json!({ "milestones": [entry] }).to_string(), Hrp::Tice)
        .expect("milestones");
    let context = Context {
        network: Arc::new(network),
        milestones: Arc::new(milestones),
        software_version: "0.1.0".into(),
        reader: Reader::open(&path, 2).expect("a reader"),
        wake: Some(index.subscribe()),
    };

    // Block 1: the typed issuance, whose bytes are in 4.6 (the unsigned part, then the witness
    // byte 00).
    let mut bytes = hex_bytes(&fenced(&text, "### 4.6 ", "text", 0));
    bytes.push(0);
    let issue = Transaction::<Operation>::decode(&bytes, &rules_in(context.milestones.at(1), 1))
        .expect("the issuance");
    let block_one = example("### 4.6 ", 0)["block"].clone();
    let mut spec = BlockSpec::new(1, [0; 32], vec![issue]);
    spec.timestamp = Some(0);
    index
        .apply(&stored(record(&spec), &block_one), |_| Ok(()))
        .expect("block 1");

    // Block 2: empty, with a donation and the producer's reward.
    let block_two = example("### 4.6 ", 1)["block"].clone();
    let metadata = &block_two["metadata"];
    let producer = address(metadata["producer"].as_str().unwrap());
    let donation = address(
        configuration["milestone"]["donations"][0]["address"]
            .as_str()
            .unwrap(),
    );
    let mut spec = BlockSpec::new(2, *producer.as_bytes(), Vec::new());
    spec.donations = vec![(
        *donation.as_bytes(),
        amount_of(&block_two["transactions"][0]["operations"][0]["amount"]),
    )];
    spec.payout = amount_text(metadata["forger_payout"].as_str().unwrap());
    spec.timestamp = Some(u32::try_from(metadata["timestamp_seconds"].as_u64().unwrap()).unwrap());
    index
        .apply(&stored(record(&spec), &block_two), |_| Ok(()))
        .expect("block 2");
    index.set_relay(2, true).expect("the relay's tip");
    Example {
        _scratch: scratch,
        index,
        context,
        path,
    }
}

pub fn amount_of(value: &Value) -> u128 {
    amount_text(value["value"].as_str().unwrap())
}

pub fn amount_text(text: &str) -> u128 {
    text.parse().expect("an amount")
}

/// `record` with the values of the example's block (`expected`: the `block` object of 4.6).
pub fn stored(mut record: BlockRecord, expected: &Value) -> BlockRecord {
    let metadata = &expected["metadata"];
    let hash =
        |value: &Value| -> [u8; 32] { hex_bytes(value.as_str().unwrap()).try_into().unwrap() };
    record.id = hash(&expected["block_identifier"]["hash"]);
    record.previous = hash(&metadata["previous_block"]);
    record.round = u32::try_from(metadata["round"].as_u64().unwrap()).unwrap();
    record.payload_length = u32::try_from(metadata["payload_length"].as_u64().unwrap()).unwrap();
    record.size = usize::try_from(metadata["size"].as_u64().unwrap()).unwrap();
    record.total_fee = amount_text(metadata["total_fee"].as_str().unwrap());
    record.reward = amount_text(metadata["reward"].as_str().unwrap());
    record.burned_fees = amount_text(metadata["burned_fees"].as_str().unwrap());
    record.payload_root = hash(&metadata["payload_root"]);
    record.witness_root = hash(&metadata["witness_root"]);
    record.economics_hash = hash(&metadata["economics_hash"]);
    record
}

impl Example {
    pub fn call(&self, path: &str, body: &Value) -> Reply {
        call(&self.context, path, body)
    }

    pub fn ask(&self, path: &str, extra: Value) -> Reply {
        let mut body = json!({ "network_identifier": example_network() });
        if let (Some(object), Some(more)) = (body.as_object_mut(), extra.as_object()) {
            object.extend(more.clone());
        }
        self.call(path, &body)
    }
}

pub fn call(context: &Context, path: &str, body: &Value) -> Reply {
    let bytes = serde_json::to_vec(body).expect("a body");
    respond(
        context,
        Plain {
            path,
            method: "POST",
            content_type: Some("application/json"),
            body: &bytes,
        },
    )
}

#[track_caller]
pub fn refused(reply: &Reply, status: u16, message: &str) {
    assert_eq!(
        (reply.status, reply.body["message"].as_str()),
        (status, Some(message)),
        "{}",
        reply.body
    );
}

#[track_caller]
pub fn refused_with(reply: &Reply, status: u16, message: &str, refusal: &str) {
    refused(reply, status, message);
    assert_eq!(reply.body["details"]["refusal"], refusal, "{}", reply.body);
}

#[track_caller]
pub fn answered(reply: &Reply) -> &Value {
    assert_eq!(reply.status, 200, "{}", reply.body);
    &reply.body
}

/// The table of errors of `api.md` section 3: code, message, HTTP status and whether the same
/// request may succeed later, in the order of the table.
pub fn spec_error_table() -> Vec<(u64, String, u64, bool)> {
    section(&spec_text(), "## 3. Errors")
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let code = cells.get(1)?.parse::<u64>().ok()?;
            let message = cells.get(2)?.trim_matches('`').to_owned();
            let status = cells.get(3)?.parse::<u64>().ok()?;
            let retriable = *cells.get(4)? == "yes";
            Some((code, message, status, retriable))
        })
        .collect()
}
