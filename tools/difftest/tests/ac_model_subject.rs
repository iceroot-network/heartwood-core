//! The reference model of the asset layer as a subject over JSON lines, and the corpus replay
//! through its decoder.

use heartwood_difftest::ac_vectors::Vectors;
use heartwood_difftest::model::corpus::{self, NOT_ASKED};
use heartwood_difftest::model::python::{Model, ModelError, default_dir};
use heartwood_difftest::scratch::ScratchDir;
use heartwood_primitives::hex;
use serde_json::{Value, json};

fn start() -> Model {
    Model::start(&default_dir()).expect("the model's driver starts")
}

/// The stored `body.decode` records of the kinds the body target reads.
fn body_records(vectors: &Vectors) -> Vec<&Value> {
    (vectors.records())
        .filter(|(_, record)| record["op"] == "body.decode")
        .filter(|(_, record)| {
            let kind = record["input"]["kind"].as_str().unwrap_or_default();
            kind.starts_with("asset_") || kind.starts_with("authority_")
        })
        .map(|(_, record)| record)
        .collect()
}

#[test]
fn the_driver_starts_answers_and_is_stopped() {
    let vectors = Vectors::stored().expect("the stored vectors load");
    let mut model = start();
    assert_eq!(
        model.ask(&json!({ "op": "reset" })),
        Ok(json!({ "ok": true }))
    );
    // The stored bytes of decode records: the model answers what its own generator wrote.
    let records = body_records(&vectors);
    assert_eq!(records.len(), 664);
    let (mut accepted, mut refused) = (0, 0);
    for record in &records {
        let input = &record["input"];
        let request = json!({ "op": "decode", "kind": input["kind"], "hex": input["hex"] });
        let answer = model.ask(&request).expect("an answer");
        assert_eq!(answer, record["output"], "{}", record["id"]);
        match answer.get("error") {
            Some(_) => refused += 1,
            None => accepted += 1,
        }
    }
    assert_eq!((accepted, refused), (32, 632));
    let digest = model.ask(&json!({ "op": "digest" })).expect("a digest");
    assert!(digest["sections"]["supply"].is_string(), "{digest}");
    assert!(
        model.stop(),
        "the driver ends by itself when its input closes"
    );
}

#[test]
fn a_fault_of_the_model_is_a_fault_and_never_an_answer() {
    let mut model = start();
    match model.ask(&json!({ "op": "no such operation" })) {
        Err(ModelError::Fault(text)) => assert!(text.contains("unknown op"), "{text}"),
        other => panic!("{other:?}"),
    }
    // The session goes on after a fault.
    assert_eq!(
        model.ask(&json!({ "op": "reset" })),
        Ok(json!({ "ok": true }))
    );
}

#[test]
fn a_replay_on_a_chain_with_several_entries_is_asked_only_with_its_milestones() {
    let mut model = start();
    model.set_entries(2);
    let plain = json!({ "op": "replay", "blocks": [] });
    match model.ask(&plain) {
        Err(ModelError::Harness(text)) => assert!(text.contains("by height"), "{text}"),
        other => panic!("{other:?}"),
    }
    // With one entry there is nothing an activation could depend on.
    model.set_entries(1);
    assert_eq!(model.ask(&plain), Ok(json!({ "blocks": [] })));
}

#[test]
fn a_corpus_is_replayed_through_both_readers_and_an_empty_one_is_not_a_pass() {
    let vectors = Vectors::stored().expect("the stored vectors load");
    let dir = ScratchDir::new("ac-replay-model").expect("a scratch directory");
    let mut model = start();
    let empty = corpus::replay(dir.path(), &mut model).expect("a replay");
    assert!(
        !empty.agrees() && !empty.is_complete(),
        "{}",
        empty.render()
    );
    // A corpus of stored inputs, as the generator wrote them: the bytes of decode records.
    let target = dir.path().join("ac_body_decode");
    std::fs::create_dir_all(&target).expect("a directory");
    let records = body_records(&vectors);
    let mut files = 0;
    for record in records.iter().step_by(3) {
        let input = &record["input"];
        let bytes = hex::decode(input["hex"].as_str().expect("hex")).expect("hex");
        let kind = input["kind"].as_str().expect("a kind");
        std::fs::write(target.join(format!("{files:04}-{kind}")), bytes).expect("a file");
        files += 1;
    }
    let replay = corpus::replay(dir.path(), &mut model).expect("a replay");
    let text = replay.render();
    assert_eq!(
        replay.targets[0],
        ("ac_body_decode", files, files * 7),
        "{text}"
    );
    // Every file is read as each of the seven bodies. Read as its own kind it is a stored record,
    // on which the two readers must agree; the readings as another kind are printed for the
    // report when they differ.
    let own: Vec<&String> = (replay.differences.iter())
        .filter(|text| {
            let kinds = corpus::TARGETS[0].1.iter();
            kinds
                .clone()
                .any(|kind| text.contains(&format!("-{kind} as {kind}:")))
        })
        .collect();
    assert!(own.is_empty(), "{own:?}");
    println!(
        "{} readings of a stored body as another kind differ between the readers",
        replay.differences.len()
    );
    for difference in replay.differences.iter().take(5) {
        println!("  {difference}");
    }
    // The swap target has no file here, so the replay is not complete whatever else it found.
    assert!(!replay.is_complete(), "{text}");
    assert!(
        text.contains(&format!("{NOT_ASKED}: 0 corpus files, NOT RUNNABLE")),
        "{text}"
    );
}
