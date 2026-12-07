//! The decode classes of the asset vectors (`ac-fields`, `ac-bodies`, `ac-ids`, `ac-fees`) against
//! the production code: every record is judged in a test of `heartwood-crypto` that runs and passes
//! here, answered by a subject of the harness, waits for a token that is off, or is held back with
//! its reason. None fails, none is partial, and none is left without an answer.

use std::cell::RefCell;

use heartwood_difftest::ac_vectors::judged::JUDGED;
use heartwood_difftest::ac_vectors::{self, Counts, Selection, Vectors};
use heartwood_difftest::id_vectors::judged::{MARKER, TestCommand, TestOutput};

const DECODE: [&str; 4] = ["ac-fields", "ac-bodies", "ac-ids", "ac-fees"];

fn selection(ac: Option<u8>) -> Selection {
    Selection {
        ac,
        classes: DECODE.iter().map(|class| (*class).to_owned()).collect(),
    }
}

fn stored() -> Vectors {
    Vectors::stored().expect("the stored vectors load")
}

#[test]
fn the_decode_classes_run_with_no_failing_partial_or_unanswered_record() {
    let vectors = stored();
    let report = ac_vectors::run(&vectors, &selection(Some(1)));
    let text = report.render();
    let totals = report.totals();
    assert_eq!(
        totals,
        Counts {
            // The unlock time (4), the amount text (15), the offer's signing message (56), the
            // two tag operations, the bodies (73) and floors (4) of TRANSFER and BURN, answered
            // by the harness.
            pass: 155,
            judged_in: 2_034,
            // An offer with a version other than 1.
            held_back: 1,
            // The length of a swap built from its parts, of the fourth milestone.
            later: 5,
            ..Counts::default()
        },
        "{text}"
    );
    assert_eq!(totals.total(), 2_195);
    // The decode classes need no code that is off: a strict run of the milestone is complete.
    assert!(report.waiting.is_empty(), "{text}");
    assert!(!report.fails(false) && !report.fails(true), "{text}");
}

/// A fake command for the judging tests: every file ends with `result` and prints the lines of
/// `printed` that are its own.
struct Fake {
    printed: Vec<(&'static str, usize)>,
    result: &'static str,
    calls: RefCell<Vec<String>>,
}

impl TestCommand for Fake {
    fn run(&self, package: &str, test: &str) -> Result<TestOutput, String> {
        self.calls.borrow_mut().push(format!("{package} {test}"));
        let mut stdout = String::new();
        // A file prints the lines of the operations it judges; an operation of several files is
        // printed whole by the first of them.
        let path = format!("packages/crypto/tests/{test}.rs");
        for (op, n) in &self.printed {
            let first = JUDGED.iter().find(|judged| judged.op == *op);
            if first.is_some_and(|judged| judged.files.first() == Some(&path.as_str())) {
                stdout.push_str(&format!("{MARKER}{op} {n}\n"));
            }
        }
        stdout.push_str(self.result);
        Ok(TestOutput {
            success: !self.result.contains("FAILED"),
            timed_out_after: None,
            stdout,
            stderr_tail: String::new(),
        })
    }
}

const PASSED: &str = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
const FAILED: &str =
    "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n";

/// The records each judged operation covers in the stored set.
fn covered(vectors: &Vectors) -> Vec<(&'static str, usize)> {
    (JUDGED.iter())
        .map(|judged| {
            let n = (vectors.records())
                .filter(|(_, r)| r["op"] == judged.op && (judged.covers)(&r["input"]))
                .count();
            (judged.op, n)
        })
        .collect()
}

#[test]
fn records_count_as_judged_only_when_the_files_passed_and_printed_their_number() {
    let vectors = stored();
    let fake = |printed, result| Fake {
        printed,
        result,
        calls: RefCell::new(Vec::new()),
    };
    // Every file passed and the lines add up.
    let command = fake(covered(&vectors), PASSED);
    let report = ac_vectors::run_with(&vectors, &selection(Some(1)), &command);
    assert_eq!(report.totals().judged_in, 2_034, "{}", report.render());
    assert_eq!(command.calls.borrow().len(), 8, "each file runs once");
    // One operation printed one record fewer: its records are not judged, the others are.
    let mut short = covered(&vectors);
    let at = (short.iter().position(|(op, _)| *op == "id.asset")).expect("id.asset");
    short[at].1 -= 1;
    let report = ac_vectors::run_with(&vectors, &selection(Some(1)), &fake(short, PASSED));
    let totals = report.totals();
    assert_eq!((totals.judged_in, totals.not_implemented), (2_034 - 45, 45));
    assert!(
        report
            .render()
            .contains("id.asset: not judged in its tests: NOT COVERED")
    );
    assert!(!report.fails(false) && report.fails(true));
    // A file that ran and failed: its records are failing, without strict too.
    let report = ac_vectors::run_with(&vectors, &selection(Some(1)), &fake(Vec::new(), FAILED));
    let totals = report.totals();
    assert_eq!((totals.judged_in, totals.fail), (0, 2_034));
    assert!(report.fails(false));
    // A file that printed no result did not run: nothing is judged and nothing fails.
    let report = ac_vectors::run_with(&vectors, &selection(Some(1)), &fake(Vec::new(), ""));
    let totals = report.totals();
    assert_eq!(
        (totals.judged_in, totals.not_implemented, totals.fail),
        (0, 2_034, 0)
    );
}

#[test]
fn a_selection_without_a_judged_record_runs_no_test_file() {
    let vectors = stored();
    let command = Fake {
        printed: Vec::new(),
        result: FAILED,
        calls: RefCell::new(Vec::new()),
    };
    let rules = Selection {
        ac: None,
        classes: vec!["ac-rules".to_owned(), "ac-docs".to_owned()],
    };
    let report = ac_vectors::run_with(&vectors, &rules, &command);
    assert!(command.calls.borrow().is_empty());
    assert_eq!(report.totals().fail, 0);
}

#[test]
fn without_a_milestone_the_swap_length_records_are_answered() {
    let vectors = stored();
    let command = Fake {
        printed: covered(&vectors),
        result: PASSED,
        calls: RefCell::new(Vec::new()),
    };
    let report = ac_vectors::run_with(&vectors, &selection(None), &command);
    let totals = report.totals();
    assert_eq!((totals.later, totals.not_runnable), (0, 0));
    assert_eq!(
        totals.pass, 160,
        "the swap length records pass beside the rest"
    );
    assert!(report.waiting.is_empty());
}
