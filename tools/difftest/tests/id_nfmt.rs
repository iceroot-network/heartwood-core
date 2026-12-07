//! The format-negative records of the specification vectors against Heartwood's decoders and
//! readers: every stored refusal of a decoder or text reader, the cut, extended and malformed
//! encodings among them, must be given with the stored code.
//!
//! A decoder judges the bytes' format only. No record that needs a tampered signature or proof is
//! in this set, and no signature is verified here.

use std::collections::BTreeMap;

use heartwood_difftest::id_vectors::{self, Selection, Vectors};
use serde_json::Value;

/// The decoders and readers whose refusal records make up the set, as (class, operation, records).
const DECODERS: [(&str, &str, usize); 9] = [
    ("I01", "address_text_parse", 30),
    ("I01", "bech32m_decode", 14),
    ("I02", "tx_decode", 27),
    ("I04", "block_decode", 3),
    ("I04", "header_decode", 16),
    ("I13", "tx_static_refusal", 75),
    ("I14", "amount_text_parse", 28),
    ("I14", "asset_id_parse", 8),
    ("I15", "tx_from_json", 39),
];

/// The vectors cut down to the refusal records of the decoders.
fn negatives() -> Vectors {
    let all = Vectors::load(&id_vectors::default_dir()).expect("the stored vectors load");
    let mut classes: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (class, records) in &all.classes {
        let kept: Vec<Value> = records
            .iter()
            .filter(|r| {
                r["output"].get("refusal").is_some()
                    && DECODERS
                        .iter()
                        .any(|(c, op, _)| c == class && r["op"] == *op)
            })
            .cloned()
            .collect();
        classes.insert(class.clone(), kept);
    }
    Vectors {
        rows: all.rows,
        classes,
    }
}

#[test]
fn every_stored_refusal_of_a_decoder_is_given_with_its_code() {
    let report = id_vectors::run(
        &negatives(),
        &Selection {
            gate: None,
            classes: vec![],
        },
    );
    for (class, op, records) in DECODERS {
        let counts = report
            .ops
            .get(&(class.to_owned(), op.to_owned()))
            .unwrap_or_else(|| panic!("no row for {class} {op}"));
        println!(
            "{class} {op}: {} of {records} pass, {} fail, {} partial, {} not implemented, {} held back",
            counts.pass, counts.fail, counts.partial, counts.not_implemented, counts.held_back
        );
        assert_eq!(counts.pass, records, "{class} {op}: {:?}", report.failures);
        assert_eq!(counts.total(), records, "{class} {op}");
    }
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
}
