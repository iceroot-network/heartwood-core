//! The judge of the asset release's route corpus against the real reference model: a small chain is
//! replayed through the model, the answers a relay gives about it are written in the shapes of
//! `docs/spec/api.md` from the model's own views by a renderer that lives in this file, and the
//! judge must pass them, name each member that is changed, and refuse an empty corpus. The renderer
//! is the inverse of the judge's member table; the test holds the table's pointers against the
//! model's real answers, which a canned view would not.

use std::collections::BTreeMap;
use std::path::Path;

use heartwood_difftest::ac_api::{Answers, Corpus, ModelViews, PythonViews, Signatures, judge};
use heartwood_difftest::model::python::default_dir;
use heartwood_primitives::{Address, Hrp, hex};
use serde_json::{Value, json};

const HRP: Hrp = Hrp::Tice;
const ROOT: u128 = 1_000_000_000_000_000_000;

fn text_of(hex_address: &str) -> String {
    Address::from_bytes(hex::decode_array::<32>(hex_address).expect("hex")).to_text(HRP)
}

fn currency(id: &str, symbol: &str, decimals: u64) -> Value {
    json!({ "symbol": symbol, "decimals": decimals, "metadata": { "asset_id": id } })
}

/// `/asset` of the model's view.
fn render_asset(view: &Value) -> Value {
    let supply = &view["supply"];
    let slot = match &view["authorities"]["asset"] {
        Value::Object(held) => json!({
            "holder": text_of(held["holder"].as_str().unwrap()),
            "pending": held["pending"].as_str().map(text_of),
        }),
        other => other.clone(),
    };
    let mut asset = json!({
        "currency": currency(view["asset_id"].as_str().unwrap(), view["symbol"].as_str().unwrap(), view["decimals"].as_u64().unwrap()),
        "counters": { "issued": supply["issued"], "burned": supply["burned"], "migrated_out": supply["migrated_out"], "hosted": supply["hosted"] },
        "supply": supply["hosted"], "name": view["name"], "supply_policy": view["supply_policy"],
        "metadata": view["metadata"], "authorities": { "asset": slot }, "locked": supply["locked"],
    });
    if let Some(created) = view.get("created").filter(|c| !c.is_null()) {
        asset["created"] = json!({
            "transaction_identifier": { "hash": created["transaction_id"] },
            "height": created["height"], "creator": text_of(created["creator"].as_str().unwrap()),
        });
    }
    asset
}

fn render_exits(view: &Value) -> Value {
    json!({
        "asset_id": view["asset_id"], "migrated_out": view["migrated_out"], "total_count": view["count"],
        "note": view["note"],
        "exits": view["exits"].as_array().unwrap().iter().map(|e| json!({
            "transaction_identifier": { "hash": e["transaction_id"] }, "height": e["height"],
            "sender": text_of(e["sender"].as_str().unwrap()), "amount": e["amount"], "memo": e["memo"],
        })).collect::<Vec<_>>(),
    })
}

fn render_balances(wallet: &Value, symbols: &BTreeMap<String, (String, u64)>) -> Value {
    let balances: Vec<Value> = wallet["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            let id = b["asset_id"].as_str().unwrap();
            let (symbol, decimals) = symbols.get(id).cloned().unwrap_or(("ROOT".to_owned(), 18));
            json!({ "value": b["balance"], "currency": currency(id, &symbol, decimals) })
        })
        .collect();
    json!({ "account_balances": [ { "balance_type": "spendable", "balances": balances, "metadata": {} } ] })
}

struct World {
    views: PythonViews,
    asset: String,
    holders: Vec<(String, String)>,
}

fn world() -> Option<World> {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        return None;
    }
    let setup = json!([
        { "fund": { "account": "alice", "amount": (1000 * ROOT).to_string() } },
        { "fund": { "account": "bob", "amount": (1000 * ROOT).to_string() } },
        { "auth": { "account": "alice", "kind": "key", "nonce": 3 } },
        { "auth": { "account": "bob", "kind": "key", "nonce": 3 } }
    ]);
    let create = json!({ "kind": "asset_create", "sender": "alice", "nonce": 4, "fee": "auto", "memo": "",
        "body": { "name": "Gold", "symbol": "GLD", "decimals": 2, "supply": "1000",
                  "metadata": { "uri": "https://example.org/g.json", "content_hash": "00".repeat(32) },
                  "distribution": [ { "recipient": "bob", "amount": "250" } ] } });
    let exit = json!({ "kind": "asset_exit", "sender": "bob", "nonce": 4, "fee": "auto", "memo": "dest",
        "body": { "asset": "native:alice:4", "amount": "10" } });
    let blocks = json!([ { "height": 10, "slot": 10, "txs": [create, exit] } ]);
    let mut views = PythonViews::replay(&default_dir(), &setup, &blocks, None)
        .expect("the model replays the chain");
    let list = views.asset_list(None, None).expect("the list");
    let asset = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["symbol"] == "GLD")
        .expect("the created asset is registered")["asset_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let holders: Vec<(String, String)> = ["alice", "bob"]
        .iter()
        .map(|name| {
            let wallet = views.wallet(name).expect("a wallet");
            (
                name.to_string(),
                wallet["address"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    Some(World {
        views,
        asset,
        holders,
    })
}

fn corpus(w: &mut World) -> Corpus {
    let mut answers = Answers::default();
    let mut symbols = BTreeMap::new();
    symbols.insert(w.asset.clone(), ("GLD".to_owned(), 2));
    let list = w.views.asset_list(None, None).unwrap();
    for asset in list["assets"].as_array().unwrap() {
        let id = asset["asset_id"].as_str().unwrap().to_owned();
        answers
            .asset
            .insert(id.clone(), json!({ "asset": render_asset(asset) }));
    }
    let rendered: Vec<Value> = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(render_asset)
        .collect();
    answers.asset_list = Some(json!({ "total_count": list["total_count"], "assets": rendered }));
    let exits = w.views.exits(&w.asset).unwrap().unwrap();
    answers.exits.insert(w.asset.clone(), render_exits(&exits));
    for (_, address) in &w.holders {
        let wallet = w.views.wallet(address).unwrap();
        answers
            .balances
            .insert(text_of(address), render_balances(&wallet, &symbols));
    }
    Corpus {
        hrp: HRP,
        every_holder: true,
        funded: false,
        supply: None,
        answers,
    }
}

#[test]
fn the_model_s_own_views_rendered_as_the_api_prints_them_pass_the_judge() {
    let Some(mut w) = world() else { return };
    let corpus = corpus(&mut w);
    let report = judge(&corpus, &mut w.views).expect("the judge runs");
    assert!(report.passes(), "{}", report.table());
    assert!(report.compared() >= 5, "{}", report.table());
    assert_eq!(report.routes["/asset/exits"].answers, 1);
    assert_eq!(report.routes["/account/all-balances"].answers, 2);
}

#[test]
fn a_changed_member_is_a_difference_and_the_target_would_fail() {
    let Some(mut w) = world() else { return };
    for (route, edit) in [
        ("/asset", "counter"),
        ("/asset/exits", "memo"),
        ("/account/all-balances", "balance"),
        ("/asset/list", "count"),
    ] {
        let mut c = corpus(&mut w);
        match edit {
            "counter" => {
                let a = c.answers.asset.get_mut(&w.asset).unwrap();
                a["asset"]["counters"]["burned"] = json!("1");
            }
            "memo" => {
                let e = c.answers.exits.get_mut(&w.asset).unwrap();
                e["exits"][0]["memo"]["text"] = json!("elsewhere");
            }
            "balance" => {
                let (_, address) = &w.holders[1];
                let b = c.answers.balances.get_mut(&text_of(address)).unwrap();
                let entries = b["account_balances"][0]["balances"].as_array_mut().unwrap();
                for entry in entries.iter_mut() {
                    if entry["currency"]["metadata"]["asset_id"] == json!(w.asset) {
                        entry["value"] = json!("1");
                    }
                }
            }
            _ => {
                c.answers.asset_list.as_mut().unwrap()["total_count"] = json!(99);
            }
        }
        let report = judge(&c, &mut w.views).unwrap();
        assert!(!report.passes(), "{route}: {}", report.table());
        assert!(
            !report.routes[route].differences.is_empty(),
            "{route}: {}",
            report.table()
        );
    }
}

#[test]
fn a_filtered_list_is_judged_with_the_filters_applied_by_the_model() {
    let Some(mut w) = world() else { return };
    let mut c = corpus(&mut w);
    let creator = w.holders[0].1.clone();
    let filtered = w.views.asset_list(Some(&creator), Some("GLD")).unwrap();
    let rendered: Vec<Value> = filtered["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(render_asset)
        .collect();
    c.answers.asset_list_filtered.push((
        Some(text_of(&creator)),
        Some("GLD".to_owned()),
        json!({ "total_count": rendered.len(), "assets": rendered }),
    ));
    let report = judge(&c, &mut w.views).unwrap();
    assert!(report.passes(), "{}", report.table());
    assert_eq!(report.routes["/asset/list"].answers, 2);
    // A filter by another creator lists nothing, and an answer that lists the asset differs.
    let other = w.holders[1].1.clone();
    c.answers.asset_list_filtered.push((
        Some(text_of(&other)),
        None,
        json!({ "total_count": 1, "assets": [ render_asset(&w.views.asset(&w.asset).unwrap().unwrap()) ] }),
    ));
    let report = judge(&c, &mut w.views).unwrap();
    assert!(!report.passes(), "{}", report.table());
}

#[test]
fn an_empty_corpus_and_a_missing_model_directory_never_pass() {
    let Some(mut w) = world() else { return };
    let empty = Corpus {
        hrp: HRP,
        every_holder: false,
        funded: false,
        supply: None,
        answers: Answers::default(),
    };
    assert!(!judge(&empty, &mut w.views).unwrap().passes());
    let missing = PythonViews::replay(
        Path::new("/nonexistent-model-directory"),
        &json!([]),
        &json!([]),
        None,
    );
    assert!(missing.is_err());
}

/// A live chain has its own chain id and genesis hash, which the ids of its assets are derived
/// from: a corpus that names them makes the model derive the same ids as the node.
#[test]
fn the_model_derives_the_asset_ids_of_the_chain_the_corpus_names() {
    use heartwood_crypto::assets::native_asset_id;
    let ok = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok();
    if !ok {
        return;
    }
    let genesis_hash = [0x11_u8; 32];
    let params = json!({ "chain_id": 7, "genesis_hash": hex::encode(&genesis_hash) });
    let setup = json!([
        { "fund": { "account": "alice", "amount": (1000 * ROOT).to_string() } },
        { "auth": { "account": "alice", "kind": "key", "nonce": 3 } }
    ]);
    let create = json!({ "kind": "asset_create", "sender": "alice", "nonce": 4, "fee": "auto", "memo": "",
        "body": { "name": "Gold", "symbol": "GLD", "decimals": 2, "supply": "1000",
                  "metadata": null, "distribution": [] } });
    let blocks = json!([ { "height": 10, "slot": 10, "txs": [create] } ]);
    let mut views = PythonViews::replay_with(&default_dir(), &setup, &blocks, None, Some(&params))
        .expect("the model replays the chain");
    let list = views.asset_list(None, None).expect("the list");
    let got = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["symbol"] == "GLD")
        .expect("the created asset is registered")["asset_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let creator = views.wallet("alice").unwrap()["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let creator =
        heartwood_primitives::Address::from_bytes(hex::decode_array::<32>(&creator).unwrap());
    let want = native_asset_id(7, &genesis_hash, &creator, 4);
    assert_eq!(got, hex::encode(want.as_bytes()));
    // Without the parameters the model uses its own, and the id is another.
    let mut plain =
        PythonViews::replay(&default_dir(), &setup, &blocks, None).expect("the default chain");
    let other = plain.asset_list(None, None).unwrap()["assets"][0]["asset_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(other, got);
}

/// The gate row's signature mode: the default and `recorded` take the signatures as recorded and
/// report no count; `verified` sends the ones the model does not hold to the verifier, and a chain
/// of transactions the model signs itself holds none, so the views are the same and the count is 0.
#[test]
fn a_verified_replay_gives_the_views_of_a_recorded_one_and_reports_its_count() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let setup = json!([
        { "fund": { "account": "alice", "amount": (1000 * ROOT).to_string() } },
        { "auth": { "account": "alice", "kind": "key", "nonce": 3 } }
    ]);
    let create = json!({ "kind": "asset_create", "sender": "alice", "nonce": 4, "fee": "auto", "memo": "",
        "body": { "name": "Gold", "symbol": "GLD", "decimals": 2, "supply": "1000",
                  "metadata": null, "distribution": [] } });
    let blocks = json!([ { "height": 10, "slot": 10, "txs": [create] } ]);
    let dir = default_dir();
    let mut recorded = PythonViews::replay(&dir, &setup, &blocks, None).expect("recorded");
    assert_eq!(recorded.verified_signatures(), None);
    let mut named =
        PythonViews::replay_signed(&dir, &setup, &blocks, None, None, Signatures::Recorded)
            .expect("recorded, named");
    assert_eq!(named.verified_signatures(), None);
    let mut verified =
        PythonViews::replay_signed(&dir, &setup, &blocks, None, None, Signatures::Verified)
            .expect("verified");
    assert_eq!(verified.verified_signatures(), Some(0));
    let list = recorded.asset_list(None, None).unwrap();
    assert_eq!(list["assets"].as_array().map(Vec::len), Some(2));
    assert_eq!(named.asset_list(None, None).unwrap(), list);
    assert_eq!(verified.asset_list(None, None).unwrap(), list);
}
