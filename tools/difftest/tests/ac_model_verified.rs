//! The model judges the signatures of stored bytes through the production verifier
//! (`"signatures": "verified"`, `tools/seedbed-model/seedbed/keys.py` `Verified`): a chain whose
//! transactions were signed in one session, replayed in another that holds none of those
//! signatures, takes each signature to the caller on the pipe, and the caller answers with
//! `heartwood_difftest::model::verify_call::answer_verify`, the production verifier. Every input is a
//! legal transaction signed honestly with the pool's keys; nothing is altered after signing.

use heartwood_difftest::model::key_pool::KeyPool;
use heartwood_difftest::model::python::{Model, default_dir};
use heartwood_difftest::model::verify_call::answer_verify;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::selftest;
use serde_json::{Value, json};

/// Ask the model one request, answering its key and signature calls from the pool and its verify
/// calls with the production verifier; returns the answer and the verdicts the verifier gave.
fn ask(model: &mut Model, pool: &KeyPool, request: &Value) -> (Value, Vec<bool>) {
    let mut verdicts = Vec::new();
    let mut on_call = |call: &str, args: &Value| -> Result<Value, String> {
        let number = |member: &str| {
            (args[member].as_u64().and_then(|n| usize::try_from(n).ok()))
                .ok_or_else(|| format!("no {member}"))
        };
        match call {
            "key" => Ok(json!({ "key": hex::encode(pool.key(number("index")?)?.as_bytes()) })),
            "sign" => {
                let message = hex::decode(args["message"].as_str().unwrap_or_default())
                    .map_err(|_| "hex".to_owned())?;
                Ok(json!({ "sig": hex::encode(pool.sign(number("key")?, &message)?.as_bytes()) }))
            }
            "verify" => {
                let answer = answer_verify(args)?;
                verdicts.push(answer["ok"] == true);
                Ok(answer)
            }
            other => Err(format!("a call {other}")),
        }
    };
    let answer = model
        .ask_with(request, &mut on_call)
        .expect("the model answers");
    (answer, verdicts)
}

fn session(pool: &KeyPool) -> Model {
    let mut model = Model::start(&default_dir()).expect("the driver starts");
    ask(&mut model, pool, &json!({ "op": "reset" }));
    ask(&mut model, pool, &json!({ "op": "pool", "size": 64 }));
    let steps = json!([{ "fund": { "account": "p0", "amount": "1000000000000000000000" } }]);
    ask(&mut model, pool, &json!({ "op": "setup", "steps": steps }));
    model
}

fn creation(nonce: u64, name: &str) -> Value {
    json!({
        "kind": "asset_create", "sender": "p0", "nonce": nonce, "fee": "auto",
        "body": { "name": name, "symbol": "GLD", "decimals": 2, "supply": "1000000",
                  "metadata": null, "distribution": [] },
    })
}

#[test]
fn the_production_verifier_judges_the_signatures_of_a_chain_another_session_signed() {
    selftest::run().expect("the verifier's self-test");
    let pool = KeyPool::new(64);
    // One session builds and signs two creations of the first account (nonce 1 carries its key).
    let mut maker = session(&pool);
    let mut raw = Vec::new();
    for (nonce, name) in [(1, "Gold"), (2, "Silver")] {
        let (built, _) = ask(
            &mut maker,
            &pool,
            &json!({ "op": "encode", "transaction": creation(nonce, name) }),
        );
        raw.push(json!({ "hex": built["hex"] }));
    }
    assert!(maker.stop());
    let blocks = json!([{ "height": 10, "slot": 10, "txs": raw }]);

    // A second session holds none of those signatures: by default it judges them itself and
    // refuses them, with `verified` the caller's verifier judges them and the chain is taken.
    let mut reader = session(&pool);
    let (plain, plain_verdicts) = ask(
        &mut reader,
        &pool,
        &json!({ "op": "replay", "blocks": blocks }),
    );
    let refused = |answer: &Value| {
        answer["blocks"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|b| b["results"].as_array().into_iter().flatten())
            .filter(|r| r.get("error").is_some())
            .count()
    };
    assert!(
        refused(&plain) > 0 && plain_verdicts.is_empty(),
        "the default never asks the caller: {plain}"
    );
    assert!(reader.stop());

    let mut reader = session(&pool);
    let (answer, verdicts) = ask(
        &mut reader,
        &pool,
        &json!({ "op": "replay", "blocks": blocks, "signatures": "verified" }),
    );
    assert_eq!(refused(&answer), 0, "{answer}");
    assert_eq!(answer["caller_verified_signatures"], 2, "{answer}");
    assert!(answer.get("unchecked_signatures").is_none());
    assert_eq!(
        verdicts,
        [true, true],
        "the verifier accepted each signature"
    );
    assert!(reader.stop());
}

#[test]
fn a_verify_call_that_is_not_well_formed_is_an_error_of_the_harness_and_a_wrong_shape_is_a_refusal()
{
    selftest::run().expect("the verifier's self-test");
    assert!(answer_verify(&json!({})).is_err());
    assert!(answer_verify(&json!({ "key": "zz", "message": "00", "signature": "00" })).is_err());
    // A key and a signature of the wrong lengths are judged, not trusted: the answer is no.
    let answer = answer_verify(&json!({ "key": "00", "message": "00", "signature": "00" }));
    assert_eq!(answer, Ok(json!({ "ok": false })));
}
