//! A network without a seedbed key answers as it did before the asset release, byte for byte.
//!
//! Every route of the release before is called over in-memory views, on three milestone files
//! none of which holds a seedbed key (a plain one, one with the finality keys, one with the fee
//! entries of the asset kinds but no switch), with a body that answers and a body that is
//! refused. The status and the bytes of each answer are compared with the file
//! `tests/data/no_seedbed_answers.txt`, which was written by this same test on the commit before
//! the release (`NO_SEEDBED_WRITE=<path>` writes the answers there instead of comparing).
//!
//! Nothing here reads the pool's log of evictions or the asset routes: the test names only the
//! routes and fields the release before had.

use std::fmt::Write as _;
use std::sync::Arc;

use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};

use crate::errors::ApiError;
use crate::plugins::rate_limit::ClientKey;
use crate::request::Fields;
use crate::response::Body;
use crate::routes::{ROUTES, dispatch};
use crate::server::ApiConfig;
use crate::testkit::{NETWORK, OneBlockChain, context_over};

const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/no_seedbed_answers.txt"
);

fn milestone_files() -> Vec<(&'static str, Value)> {
    let base = json!({ "height": 1, "activeValidators": 1, "blockTime": 8 });
    let mut finality = base.clone();
    for key in [
        "finality.rulesFrom",
        "finality.fieldsFrom",
        "finality.roundsBySlot",
    ] {
        finality[key] = json!(true);
    }
    let mut fees = base.clone();
    fees["dynamicFees.minFee"] = json!("31250000000000");
    fees["dynamicFees.witnessAllowance"] = json!({ "ml-dsa-65": 3000 });
    fees["dynamicFees.addonBytes"] = json!({ "transfer": 85 });
    vec![
        ("plain", json!({ "milestones": [base] })),
        ("finality", json!({ "milestones": [finality] })),
        ("fees", json!({ "milestones": [fees] })),
    ]
}

/// The calls of the release before: the route and a body, which may be refused.
fn calls() -> Vec<(&'static str, Value)> {
    let me = Address::from_bytes([0x11; 32]).to_text(Hrp::Tice);
    let zero = "00".repeat(32);
    let account = json!({ "address": me });
    let root = json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": zero } });
    vec![
        ("/network/list", json!({})),
        ("/network/status", json!({})),
        ("/network/options", json!({})),
        ("/network/configuration", json!({})),
        ("/network/fees", json!({})),
        (
            "/network/fees",
            json!({ "estimates": [{ "operation": "TRANSFER", "size": 100, "signatures": 1 }] }),
        ),
        ("/block", json!({ "block_identifier": { "index": 1 } })),
        ("/block", json!({ "block_identifier": { "index": 5 } })),
        (
            "/block/transaction",
            json!({ "block_identifier": { "index": 1 }, "transaction_identifier": { "hash": zero } }),
        ),
        ("/mempool", json!({})),
        (
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": zero } }),
        ),
        ("/account/balance", json!({ "account_identifier": account })),
        (
            "/account/balance",
            json!({ "account_identifier": account, "currencies": [root] }),
        ),
        (
            "/account/all-balances",
            json!({ "account_identifier": account }),
        ),
        ("/account/details", json!({ "account_identifier": account })),
        (
            "/transaction/submit",
            json!({ "transactions": [{ "signed_transaction": "00" }] }),
        ),
        ("/validator/list", json!({})),
        (
            "/validator",
            json!({ "validator_identifier": { "name": "alice" } }),
        ),
        (
            "/validator/voters",
            json!({ "validator_identifier": { "name": "alice" } }),
        ),
        ("/round/validators", json!({})),
        ("/finality/status", json!({})),
        ("/finality/stall", json!({})),
        (
            "/finality/validator",
            json!({ "validator_identifier": { "name": "alice" } }),
        ),
        (
            "/finality/evidence",
            json!({ "validator_identifier": { "name": "alice" } }),
        ),
        ("/finality/election", json!({})),
        ("/finality/configuration", json!({})),
        ("/name", json!({ "name": "alice" })),
        ("/asset/list", json!({})),
        ("/asset/list", json!({ "offset": 0, "limit": 1 })),
        ("/asset", json!({ "asset_id": zero })),
        ("/asset", json!({ "asset_id": "cc".repeat(32) })),
        ("/api.json", json!({})),
        ("/account/coins", json!({})),
        ("/search/blocks", json!({})),
    ]
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(future)
}

/// The text of every answer of every call on every milestone file.
fn answers() -> String {
    let mut out = String::new();
    for (label, file) in milestone_files() {
        let context = context_over(
            ApiConfig::new(([127, 0, 0, 1], 0).into()),
            Arc::new(OneBlockChain::new()),
            &file,
        );
        for (path, mut body) in calls() {
            let spec = ROUTES
                .iter()
                .find(|spec| spec.path == path)
                .unwrap_or_else(|| panic!("no route {path}"));
            if spec.network {
                body["network_identifier"] = json!({ "blockchain": "iceroot", "network": NETWORK });
            }
            let fields = Fields::from_value(body.clone())
                .unwrap_or_else(|error: ApiError| panic!("{path}: {}", error.body()));
            let in_process = ClientKey::V4(std::net::Ipv4Addr::UNSPECIFIED);
            let answer = block_on(dispatch(&context, spec, &fields, in_process));
            let text = match answer {
                Ok(reply) => match reply.body {
                    Body::Json(value) => format!("{} {value}", reply.status),
                    Body::Text(text) => format!(
                        "{} text {} {}",
                        reply.status,
                        text.len(),
                        heartwood_primitives::hex::encode(&heartwood_primitives::hash::sha256(
                            text.as_bytes()
                        ))
                    ),
                },
                Err(error) => format!("{} {}", error.status(), error.body()),
            };
            writeln!(out, "{label} {path} {body}\n  -> {text}").expect("text");
        }
    }
    out
}

#[test]
fn a_network_without_a_seedbed_key_answers_as_before_the_release() {
    let now = answers();
    if let Ok(path) = std::env::var("NO_SEEDBED_WRITE") {
        std::fs::write(&path, &now).expect("the answers are written");
        return;
    }
    let before = std::fs::read_to_string(GOLDEN).expect("the answers of the release before");
    if before != now {
        let (a, b): (Vec<&str>, Vec<&str>) = (before.lines().collect(), now.lines().collect());
        for (index, (was, is)) in a.iter().zip(b.iter()).enumerate() {
            assert_eq!(was, is, "line {index} of the answers differs");
        }
        assert_eq!(a.len(), b.len(), "the number of lines differs");
    }
}
