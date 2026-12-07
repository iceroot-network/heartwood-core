//! The transaction decoder with the real operation type, against the stored transaction records
//! `vectors/id/I02`: the positive records and the ordinary refusals (the cut and patched ones are
//! left for the separate security run). The envelope tests use a stand-in operation type; this one
//! shows that the real type, behind the same seam, reads the same records the same way.

use heartwood_crypto::transactions::codec::{GENESIS_PAIRS, Transaction, TxRules};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::hex;
use serde_json::Value;

type Tx = Transaction<Operation>;

fn records() -> Vec<Value> {
    let path = format!("{}/../../vectors/id/I02.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v.get("meta").is_none())
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("no {key}"))
}

/// The refusal records whose bytes are cut, appended to or patched to be invalid text.
fn is_byte_patched(note: &str) -> bool {
    note.contains("after the end") || note.contains("not UTF-8") || note.contains("cut inside")
}

#[test]
fn the_real_operation_type_reads_the_stored_transactions_like_the_reference() {
    let (mut accepted, mut refused) = (0, 0);
    for record in records() {
        if record["op"] != "tx_decode" {
            continue;
        }
        let note = text(&record, "note");
        let bytes = hex::decode(text(&record["input"], "t")).unwrap();
        let decoded = Tx::decode(&bytes, &TxRules::default());
        match record["output"].get("refusal").and_then(Value::as_str) {
            Some(_) if is_byte_patched(note) => {}
            Some(code) => {
                assert_eq!(
                    decoded.err().map(|e| e.code().to_owned()).as_deref(),
                    Some(code),
                    "{note}"
                );
                refused += 1;
            }
            None => {
                let tx = decoded.unwrap_or_else(|e| panic!("{note}: {}", e.code()));
                let fields = &record["output"]["fields"];
                assert_eq!(tx.type_name(), text(fields, "type_name"), "{note}");
                assert_eq!(
                    hex::encode(&tx.id().0),
                    text(&record["output"], "txid"),
                    "{note}"
                );
                let again = Tx::from_parts(tx.unsigned(), tx.witnesses(), &TxRules::default())
                    .unwrap_or_else(|e| panic!("{note}: {e:?}"));
                assert_eq!(again.bytes(), bytes.as_slice(), "{note}");
                accepted += 1;
            }
        }
    }
    eprintln!("I02 through the real operation type: {accepted} accepted, {refused} refused");
    assert_eq!((accepted, refused), (25, 23));
}

#[test]
fn the_genesis_pairs_of_the_codec_are_those_the_registry_allows() {
    let mut allowed: Vec<(u32, u16)> = OperationKind::ALL
        .into_iter()
        .filter(|kind| kind.allowed_in_genesis())
        .map(|kind| (kind.group(), kind.type_id()))
        .collect();
    let mut listed = GENESIS_PAIRS.to_vec();
    allowed.sort_unstable();
    listed.sort_unstable();
    assert_eq!(allowed, listed);
}
