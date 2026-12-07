//! The key pool of the asset harness: equal answers on two runs, every signature verifies, an
//! unknown key is refused, and one round trip with the real driver in pool mode: a creation the
//! model builds decodes with the production decoder, and its witness verifies for the key it
//! carries.

use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Authentication, Transaction};
use heartwood_difftest::model::key_pool::KeyPool;
use heartwood_difftest::model::python::{Model, default_dir};
use heartwood_difftest::subjects::assets_apply::{rules_of, scope};
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, selftest, verify,
};
use heartwood_transactions::pool_query::tx_rules;
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

#[test]
fn two_pools_give_equal_keys_and_signatures_and_every_signature_verifies() {
    selftest::run().expect("the verifier's self-test");
    let (one, two) = (KeyPool::new(8), KeyPool::new(8));
    assert_eq!(one.len(), 8);
    let message = b"a message of the asset stage";
    for index in 0..3 {
        let key = one.key(index).expect("a key");
        assert_eq!(key, two.key(index).expect("a key"));
        let signature = one.sign(index, message).expect("a signature");
        assert_eq!(signature, two.sign(index, message).expect("a signature"));
        assert!(verify(
            &POLICY,
            InputKind::Transaction,
            &key,
            message,
            &signature
        ));
        assert!(!verify(
            &POLICY,
            InputKind::Transaction,
            &key,
            b"another message",
            &signature
        ));
    }
    assert_ne!(one.key(0).expect("a key"), one.key(1).expect("a key"));
}

#[test]
fn a_key_that_is_not_of_the_pool_is_refused() {
    let pool = KeyPool::new(4);
    assert!(pool.key(4).is_err());
    assert!(pool.sign(4, b"m").is_err());
    assert!(pool.sign(usize::MAX, b"m").is_err());
    assert_eq!(KeyPool::new(usize::MAX).len(), 100_000);
}

/// Ask the model one request, answering its key and signature calls from the pool.
fn ask(model: &mut Model, pool: &KeyPool, request: &Value) -> Value {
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
            other => Err(format!("a call {other}")),
        }
    };
    model
        .ask_with(request, &mut on_call)
        .expect("the model answers")
}

#[test]
fn a_creation_the_model_builds_with_the_pool_decodes_and_its_witness_verifies() {
    selftest::run().expect("the verifier's self-test");
    let pool = KeyPool::new(64);
    let mut model = Model::start(&default_dir()).expect("the driver starts");
    ask(&mut model, &pool, &json!({ "op": "reset" }));
    assert_eq!(
        ask(&mut model, &pool, &json!({ "op": "pool", "size": 64 }))["size"],
        64
    );
    // The first transaction of an account carries its key (nonce 1).
    let steps = json!([{ "fund": { "account": "p0", "amount": "1000000000000000000000" } }]);
    ask(&mut model, &pool, &json!({ "op": "setup", "steps": steps }));
    let creation = json!({
        "kind": "asset_create", "sender": "p0", "nonce": 1, "fee": "auto",
        "body": { "name": "Gold", "symbol": "GLD", "decimals": 2, "supply": "1000000",
                  "metadata": null, "distribution": [] },
    });
    let built = ask(
        &mut model,
        &pool,
        &json!({ "op": "encode", "transaction": creation }),
    );
    let raw = hex::decode(built["hex"].as_str().expect("the bytes")).expect("hex");
    let rules = rules_of(None).expect("the rules");
    let params = heartwood_state::milestone_values::params_of_round(&rules.milestones, 1);
    let transaction = Transaction::<Operation>::decode(&raw, &tx_rules(params))
        .expect("the production decoder reads the model's bytes");
    let record = Authentication::from_carried_key(&transaction)
        .expect("a nonce-1 transaction carries its key");
    transaction
        .verify_witness(&record, &scope(), &POLICY)
        .expect("the witness verifies for the key it carries");
    assert!(model.stop());
}
