//! `genesis verify` on a genesis of the distribution format 1, with which the public test network was
//! started. `genesis assemble` makes no such genesis, so this test writes the three files of one from
//! the parts the command uses.
//!
//! DRAFT: not approved for a public network. Every address, key and name is a synthetic value of the
//! shared test world; none is a real one.

#[path = "../../../../crypto/tests/common/distribution_v1.rs"]
mod distribution_v1;
#[path = "../../../../crypto/tests/common/distribution_world.rs"]
mod distribution_world;

use std::fs;
use std::path::Path;
use std::process::Command;

use heartwood_crypto::genesis::build;
use heartwood_crypto::transactions::TxRules;
use heartwood_primitives::hex;
use serde_json::{Map, Value, json};

use self::distribution_world::{ROOT, Tx, World, milestones_text};
use super::verify;
use crate::genesis::assemble::{
    assemble, full_manifest, genesis_document, genesis_inputs, pinned_network, read_inputs,
};
use crate::genesis::files::{Ceremony, RequestFile, RequestKind, json_text};

/// The files of the inputs directory of `world`, as the ceremony commands read them.
fn write_inputs(dir: &Path, world: &World) {
    let inputs = &world.inputs;
    fs::create_dir_all(dir.join("requests")).expect("the directories");
    let put = |name: &str, text: String| fs::write(dir.join(name), text).expect("an input");
    let network = json_text(&inputs.network.to_json()).expect("the network");
    let ceremony = Ceremony::new(&inputs.network, inputs.ceremony_nonce).expect("the ceremony");
    put("network.json", network);
    put("milestones.json", milestones_text(53));
    put("ceremony.json", ceremony.to_json().expect("its text"));
    let mut pools = Map::new();
    for (pool, account) in &world.plan.accounts {
        pools.insert(pool.key().to_owned(), json!(hex::encode(account)));
    }
    let mut lines = Vec::new();
    for line in &world.plan.lines {
        lines.push(
            json!({"pool": line.pool.key(), "recipient": hex::encode(&line.recipient),
                          "amount": line.amount.to_string()}),
        );
    }
    let distribution =
        json!({"format": "heartwood-genesis-distribution/1", "pools": pools, "lines": lines});
    put("distribution.json", distribution.to_string());
    let validators = inputs.validator_requests.iter().map(|request| &request.0);
    for (kind, requests) in [
        (
            RequestKind::Conversion,
            inputs.pool_conversions.iter().collect(),
        ),
        (RequestKind::Name, inputs.names.iter().collect()),
        (RequestKind::Validator, validators.collect::<Vec<_>>()),
    ] {
        for (index, request) in requests.into_iter().enumerate() {
            let tx = Tx::decode(&request.0, &TxRules::default().for_genesis()).expect("a request");
            let file = RequestFile {
                kind,
                ceremony_id: ceremony.id,
                sender: tx.unsigned().sender,
                nonce: tx.unsigned().nonce,
                transaction: request.0.clone(),
            };
            let name = format!("requests/{}-{index:02}.json", kind.word());
            put(&name, file.to_json().expect("its text"));
        }
    }
}

#[test]
fn a_genesis_of_format_1_verifies_and_none_is_assembled() {
    let root = std::env::temp_dir().join(format!("hw-cli-genesis-format-1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (from, published) = (root.join("inputs"), root.join("genesis"));
    let mut world = distribution_v1::world(distribution_v1::network_of(17_668));
    write_inputs(&from, &world);

    let read = read_inputs(&from).expect("the inputs");
    let inputs = genesis_inputs(&read).expect("the inputs of the builder");
    let output = build(&inputs).expect("the builder alone knows no version");
    assert_eq!(output.genesis_hash, world.output.genesis_hash);
    let genesis = genesis_document(&inputs, &output, &read).expect("the genesis file");
    let network = pinned_network(&inputs, output.genesis_hash).expect("the network file");
    let manifest = full_manifest(&output, &read, &genesis, &network);
    fs::create_dir_all(&published).expect("a directory");
    for (name, text) in [
        ("genesisBlock.json", genesis),
        ("genesis-manifest.json", manifest.to_json().expect("text")),
        ("network.json", network),
    ] {
        fs::write(published.join(name), text).expect("a file of the genesis");
    }

    let found = verify(&from, &published).expect("it verifies");
    assert_eq!(found.genesis_hash, hex::encode(&output.genesis_hash));
    assert_eq!(found.transactions, 1 + 8 + 2 + 53);
    let reference = Command::new("python3")
        .args(["-B", "-m", "idref.genesis", "distribution-dir"])
        .arg(&from)
        .current_dir(format!("{ROOT}/tools/idref"))
        .output()
        .expect("python3 runs");
    let answer: Value = serde_json::from_slice(&reference.stdout).expect("an answer");
    assert_eq!(answer["genesisHash"], found.genesis_hash, "{answer}");

    let again = root.join("again");
    let refused = assemble(&from, &again, "test").unwrap_err();
    assert_eq!(refused.code(), "distribution_profile", "{refused}");
    assert!(!again.exists(), "nothing is written");

    // The same inputs for a network with the chain id of mainnet.
    world.inputs.network.chain_id = 7_668;
    let mainnet = root.join("mainnet");
    write_inputs(&mainnet, &world);
    let refused = verify(&mainnet, &published).unwrap_err();
    assert_eq!(refused.code(), "distribution_profile", "{refused}");
    let _ = fs::remove_dir_all(&root);
}
