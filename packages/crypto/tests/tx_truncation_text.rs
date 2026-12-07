//! The text of a truncation refusal. A body reader does not say how many bytes the failed read
//! needed, so the text of a body truncation gives only the offset and the bytes left; a cut in
//! the header keeps the count the cursor reports.

use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::hex;
use serde_json::Value;

type Tx = Transaction<Operation>;

fn accepted_transactions() -> Vec<Tx> {
    let path = format!("{}/../../vectors/id/I02.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v.get("meta").is_none() && v["op"] == "tx_decode")
        .filter(|v| v["output"].get("refusal").is_none())
        .map(|v| {
            let bytes = hex::decode(v["input"]["t"].as_str().unwrap()).unwrap();
            Tx::decode(&bytes, &TxRules::default()).unwrap()
        })
        .collect()
}

#[test]
fn a_body_cut_inside_a_field_names_the_offset_and_the_bytes_left_and_no_count() {
    let mut checked = 0;
    for tx in accepted_transactions() {
        let cut = tx.unsigned_bytes().len() - 1;
        let Err(error) = Tx::decode(&tx.bytes()[..cut], &TxRules::default()) else {
            continue;
        };
        if error.code() != "truncated" {
            continue;
        }
        let text = error.to_string();
        let rest = text
            .strip_prefix("truncated: unexpected end of input at offset ")
            .unwrap_or_else(|| panic!("unexpected text: {text}"));
        let (offset, left) = rest
            .split_once(", ")
            .unwrap_or_else(|| panic!("unexpected text: {text}"));
        let offset: usize = offset.parse().unwrap_or_else(|_| panic!("{text}"));
        let left: usize = left
            .strip_suffix(" left")
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(offset + left, cut, "{text}");
        assert!(!text.contains("needed"), "{text}");
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} body truncations were seen");
}

#[test]
fn a_header_cut_keeps_the_count_the_cursor_reports() {
    let tx = accepted_transactions().remove(0);
    let error = Tx::decode(&tx.bytes()[..3], &TxRules::default()).unwrap_err();
    assert_eq!(error.code(), "truncated");
    let text = error.to_string();
    assert!(text.contains("bytes needed"), "{text}");
    let remaining: usize = text
        .rsplit(", ")
        .next()
        .and_then(|t| t.strip_suffix(" left"))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{text}"));
    assert!(remaining < 3, "{text}");
}
