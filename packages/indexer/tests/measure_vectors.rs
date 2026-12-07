//! The specification vectors of class I19 (`vectors/id/I19.jsonl`): the declaration memo, the
//! effective time of terms and the reliability figure, judged from plain values. The records are
//! stored; nothing here makes or changes a byte. The reliability records are the file the
//! indexer, the reference, the validators portal and the vote library share.

use std::path::PathBuf;

use heartwood_indexer::declarations::parse;
use heartwood_indexer::reliability::{count_run, figure, seated_seconds};
use heartwood_indexer::terms::effective_from;
use serde_json::Value;

fn records(op: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id/I19.jsonl");
    let text = std::fs::read_to_string(path).expect("the vector file");
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a record"))
        .filter(|record| record["op"] == op)
        .collect()
}

/// The line the vector runner (`difftest id-vec`) reads: how many records of `op` this test judged.
/// It is printed after the last record has been judged, so a test that stopped early prints none.
fn judged(op: &str, count: usize) {
    println!("vector records judged: {op} {count}");
}

fn whole(value: &Value) -> i64 {
    value.as_i64().expect("a whole number")
}

#[test]
fn the_declaration_memos_are_judged_as_the_vectors_say() {
    let all = records("declaration_memo");
    assert!(all.len() > 40, "{} records", all.len());
    let mut done = 0;
    for record in &all {
        let memo = record["input"]["memo"].as_str().expect("a memo");
        let want = &record["output"];
        match parse(memo) {
            None => assert_eq!(want["verdict"], "unparsed", "{memo}"),
            Some(declared) => {
                assert_eq!(want["verdict"], "parsed", "{memo}");
                assert_eq!(
                    want["complete"].as_bool(),
                    Some(declared.complete()),
                    "{memo}"
                );
                let fields = want["fields"].as_object().expect("fields");
                for (name, value) in [
                    ("operator", &declared.operator),
                    ("host", &declared.host),
                    ("country", &declared.country),
                ] {
                    assert_eq!(
                        fields.get(name).and_then(Value::as_str),
                        value.as_deref(),
                        "{memo}: {name}"
                    );
                }
                assert_eq!(
                    fields.len(),
                    [&declared.operator, &declared.host, &declared.country]
                        .iter()
                        .filter(|value| value.is_some())
                        .count(),
                    "{memo}"
                );
            }
        }
        done += 1;
    }
    judged("declaration_memo", done);
}

#[test]
fn the_effective_time_of_terms_is_the_one_of_the_vectors() {
    let all = records("terms_effective");
    assert!(all.len() >= 12, "{} records", all.len());
    let mut done = 0;
    for record in &all {
        let input = &record["input"];
        let days = u8::try_from(whole(&input["interval_days"])).expect("days");
        assert_eq!(
            effective_from(whole(&input["declared_seconds"]), days),
            whole(&record["output"]["effective_seconds"]),
            "{}",
            record["note"]
        );
        done += 1;
    }
    judged("terms_effective", done);
}

fn runs(list: &Value) -> Vec<(i64, i64, u64)> {
    list.as_array()
        .expect("runs")
        .iter()
        .map(|run| {
            (
                whole(&run[0]),
                whole(&run[1]),
                u64::try_from(whole(&run[2])).expect("a count"),
            )
        })
        .collect()
}

#[test]
fn the_reliability_figures_are_the_ones_the_portal_and_the_vote_library_pass() {
    let all = records("reliability");
    assert!(all.len() >= 28, "{} records", all.len());
    let mut done = 0;
    for record in &all {
        let input = &record["input"];
        let (as_of, days) = (
            whole(&input["as_of_seconds"]),
            u32::try_from(whole(&input["window_days"])).expect("days"),
        );
        let periods: Vec<(i64, i64)> = input["seated"]
            .as_array()
            .expect("periods")
            .iter()
            .map(|period| (whole(&period[0]), whole(&period[1])))
            .collect();
        let (low, high) = heartwood_indexer::reliability::bounds(as_of, days);
        let count = |list: &Value| -> u64 {
            runs(list)
                .iter()
                .map(|&(start, step, count)| count_run(start, step, count, low, high))
                .sum()
        };
        let (produced, missed) = (count(&input["produced"]), count(&input["missed"]));
        let seated = seated_seconds(as_of, days, &periods);
        let got = figure(days, seated, produced, missed);
        let want = &record["output"];
        let note = &record["note"];
        assert_eq!(want["produced"].as_u64(), Some(got.produced), "{note}");
        assert_eq!(want["missed"].as_u64(), Some(got.missed), "{note}");
        assert_eq!(
            want["seated_seconds"].as_u64(),
            Some(got.seated_seconds),
            "{note}"
        );
        match got.ppm {
            Ok(ppm) => {
                assert_eq!(want["ppm"].as_u64(), Some(ppm), "{note}");
                assert!(want["reason"].is_null(), "{note}");
            }
            Err(reason) => {
                assert!(want["ppm"].is_null(), "{note}");
                assert_eq!(want["reason"].as_str(), Some(reason.code()), "{note}");
            }
        }
        done += 1;
    }
    judged("reliability", done);
}
