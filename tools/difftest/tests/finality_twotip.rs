//! `difftest finality compare twotip` and `partition`: a node's view of the held tree at the header
//! level, run through the crates of the release and through the finality reference, record by
//! record.
//!
//! No crafted input: every header is made by the harness's honest header builder with plain values
//! (an id, a parent, a height, a slot, a producer and the two finality fields; no key, no signature,
//! no body). The second header of a two-tip is the legal double sign at the header level: the same
//! slot and producer, the first's previous forged height, the prevoted height its own branch
//! expects. The plans and the negative plans are test-tool input (plain JSON values of the plan
//! format), and the one kill is a view of the harness that does not demote, which the comparison must
//! report at the delivery of the second header.
//!
//! The plan TT-04 runs three producers with two forgers on one key (a second signing record that signs
//! the second header and then the slots the plan names): the next header of a second forger whose
//! second header stood on the parent's parent is the second member of a new pair, across slots, with
//! the first header of the two-tip. Both sides judge each forger's record by `docs/finality.md`
//! section 12 literally and name the contradictions across slots in every delivery's record.

use heartwood_difftest::lockstep::tree::{
    Forger, GENESIS, Header, Id, Mutation, Op, TreeRun, TwotipPlan, compare_partition, compare_run,
    contradiction, counts, differences, header_id, load_plans, partition_draw, partition_facts,
    partition_run, plan_dir, reference_request, run_reference, twotip_run, twotip_summary,
};
use heartwood_primitives::hex;
use serde_json::{Value, json};

fn plan_file(name: &str) -> TwotipPlan {
    TwotipPlan::load(&plan_dir().join(name)).expect("a plan")
}

fn plan_of(value: &Value) -> Result<TwotipPlan, String> {
    TwotipPlan::parse(&value.to_string())
}

/// The record of the delivery of `id`.
fn delivery<'r>(run: &'r TreeRun, id: &Id) -> &'r Value {
    let i = run
        .ops
        .iter()
        .position(|op| matches!(op, Op::Deliver { id: d, .. } if d == id))
        .expect("the header was delivered");
    &run.records[i]
}

/// The first and the second header made in `slot`.
fn pair_in(run: &TreeRun, slot: u32) -> (Id, Id) {
    let made: Vec<Id> = run
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Make { header, .. } if header.slot == slot => Some(header.id),
            _ => None,
        })
        .collect();
    assert_eq!(made.len(), 2, "slot {slot} has two headers");
    (made[0], made[1])
}

/// The header made in the first slot after `slot` in which one is made.
fn next_after(run: &TreeRun, slot: u32) -> heartwood_difftest::lockstep::tree::Header {
    run.ops
        .iter()
        .find_map(|op| match op {
            Op::Make { header, .. } if header.slot > slot => Some(*header),
            _ => None,
        })
        .expect("a header after the slot")
}

fn header(run: &TreeRun, id: &Id) -> heartwood_difftest::lockstep::tree::Header {
    *run.headers.get(id).expect("a header made")
}

/// Every plan file: the two sides agree on every record (the builder's header and, after each
/// delivery, rules 1 to 3, the branch's tally, the pair and its contradiction, the fork choice, the
/// demotion, the tip and the floor), no header is refused by a rule (the plans are legal), every
/// pair is evidence, and the counts of each file are as pinned.
#[test]
fn every_plan_agrees_with_the_reference_header_by_header() {
    let plans = load_plans(&plan_dir()).expect("the plan files");
    let ids: Vec<&str> = plans.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        ["TT-02", "TT-03", "TT-04", "TT-01"],
        "the plan files by name"
    );
    for plan in &plans {
        let run = twotip_run(plan, Mutation::None).expect("the run");
        compare_run(&run).unwrap_or_else(|e| panic!("{}: {e}", plan.id));
        let c = counts(&run);
        assert_eq!(c.refused, 0, "{}: a legal plan has no refusal", plan.id);
        assert_eq!(
            c.pairs.len(),
            plan.twotips.len(),
            "{}: one pair per two-tip",
            plan.id
        );
        assert!(
            c.pairs.iter().all(Option::is_some),
            "{}: every pair is evidence: {:?}",
            plan.id,
            c.pairs
        );
        assert!(
            !c.verdicts.contains_key("RefuseConflictsWithFinality"),
            "{}: no header of a single view conflicts with its finality",
            plan.id
        );
    }
}

/// The lines of the four files, pinned: the shape of each two-tip shows in the pairs, the
/// demotions and the blocks taken back (and, in TT-04, the pairs across slots of the second forgers).
#[test]
fn the_plans_show_what_their_files_pin() {
    let pinned = [
        ("twotip-plan.json", PIN_TT01),
        ("tt-02-four-seats.json", PIN_TT02),
        ("tt-03-ten-seats.json", PIN_TT03),
        ("tt-04-two-forgers.json", PIN_TT04),
    ];
    for (file, want) in pinned {
        let run = twotip_run(&plan_file(file), Mutation::None).expect("the run");
        assert_eq!(twotip_summary(&run), want, "{file}");
    }
}

const PIN_TT01: &str = "270 headers, 6 pairs (DoubleForge, DoubleForge, OverlappingVotes, OverlappingVotes, DoubleForge, DoubleForge), 6 demotions (6 to the parent, 7 blocks taken back), 0 headers refused by rules 1 to 3, tip at height 260, finalized 187";
const PIN_TT02: &str = "18 headers, 4 pairs (DoubleForge, OverlappingVotes, DoubleForge, OverlappingVotes), 4 demotions (4 to the parent, 4 blocks taken back), 0 headers refused by rules 1 to 3, tip at height 12, finalized 4";
const PIN_TT03: &str = "53 headers, 4 pairs (DoubleForge, OverlappingVotes, DoubleForge, OverlappingVotes), 4 demotions (4 to the parent, 6 blocks taken back), 0 headers refused by rules 1 to 3, tip at height 48, finalized 35";
const PIN_TT04: &str = "37 headers, 3 pairs (OverlappingVotes, DoubleForge, OverlappingVotes), 3 demotions (3 to the parent, 3 blocks taken back), 0 headers refused by rules 1 to 3, tip at height 33, finalized 24, 2 pairs across slots (OverlappingVotes, OverlappingVotes)";

/// A pair of siblings without a child (TT-01, slot 60): the view takes the first, the second makes
/// the pair, the first is taken back and the view stands on the parent; the next header is built on
/// that parent.
#[test]
fn a_sibling_pair_without_a_child_is_demoted_and_the_next_slot_builds_on_the_parent() {
    let run = twotip_run(&plan_file("twotip-plan.json"), Mutation::None).expect("the run");
    let (x, x2) = pair_in(&run, 60);
    let (hx, hx2) = (header(&run, &x), header(&run, &x2));
    assert_eq!(hx.parent, hx2.parent, "siblings");
    assert_eq!((hx.mhpf, hx.mhp), (hx2.mhpf, hx2.mhp), "the same fields");
    assert_eq!(delivery(&run, &x)["fork"], "TakeCandidate");
    let second = delivery(&run, &x2);
    assert_eq!(second["fork"], "pair");
    assert_eq!(second["demotion"], json!([1, "parent"]));
    assert_eq!(second["tip"], json!(hex::encode(&hx.parent)));
    assert_eq!(
        next_after(&run, 60).parent,
        hx.parent,
        "the next slot builds on the parent"
    );
}

/// A pair whose second gets the next block (TT-01, slot 75): the first is demoted, the next
/// header is built on the second and taken, and the second stays on the view's chain to the end.
#[test]
fn the_pair_member_with_a_child_stays() {
    let run = twotip_run(&plan_file("twotip-plan.json"), Mutation::None).expect("the run");
    let (x, x2) = pair_in(&run, 75);
    assert_eq!(delivery(&run, &x2)["demotion"], json!([1, "parent"]));
    let child = next_after(&run, 75);
    assert_eq!(child.parent, x2, "the next header is built on the second");
    assert_eq!(delivery(&run, &child.id)["fork"], "TakeCandidate");
    let view = &run.views[0];
    assert!(view.chain().contains(&x2), "the member with a child stays");
    assert!(
        !view.chain().contains(&x),
        "the member without one does not"
    );
}

/// A second header on the parent's parent (TT-01, slot 120) is a pair whatever the heights: one
/// below the first, read as evidence by the predicate, and the first is demoted.
#[test]
fn a_pair_on_the_parent_s_parent_is_a_pair() {
    let run = twotip_run(&plan_file("twotip-plan.json"), Mutation::None).expect("the run");
    let (x, x2) = pair_in(&run, 120);
    let (hx, hx2) = (header(&run, &x), header(&run, &x2));
    assert_eq!(hx2.height + 1, hx.height, "one below");
    assert_eq!(
        hx2.parent,
        header(&run, &hx.parent).parent,
        "on the parent's parent"
    );
    let second = delivery(&run, &x2);
    assert_eq!(second["pair"][0], json!(hex::encode(&x)));
    assert!(
        second["pair"][1].is_string(),
        "evidence: {}",
        second["pair"]
    );
    assert_eq!(second["demotion"], json!([1, "parent"]));
}

/// A pair on the second header of a pair, the second of which had the next block (TT-01, slots
/// 200 and 201): the tip and its parent are both pair members, both are taken back.
#[test]
fn a_pair_on_the_second_of_a_pair_takes_both_back() {
    let run = twotip_run(&plan_file("twotip-plan.json"), Mutation::None).expect("the run");
    let (_, x2) = pair_in(&run, 200);
    let (y, y2) = pair_in(&run, 201);
    assert_eq!(header(&run, &y).parent, x2);
    assert_eq!(header(&run, &y2).parent, x2);
    assert_eq!(delivery(&run, &y2)["demotion"], json!([2, "parent"]));
    assert_eq!(
        delivery(&run, &y2)["tip"],
        json!(hex::encode(&header(&run, &x2).parent))
    );
}

/// Each pair of every plan contradicts on both sides: the records agree and the kind is never
/// empty; the predicate reads the pair the same in either order.
#[test]
fn each_pair_contradicts_in_both() {
    for plan in load_plans(&plan_dir()).expect("the plans") {
        let run = twotip_run(&plan, Mutation::None).expect("the run");
        let reference = run_reference(&reference_request(&run)).expect("the reference");
        let mut pairs = 0;
        for (r, p) in run.records.iter().zip(&reference) {
            if !r["pair"].is_null() {
                pairs += 1;
                assert_eq!(r["pair"], p["pair"], "{}", plan.id);
                assert!(r["pair"][1].is_string(), "{}: {}", plan.id, r["pair"]);
            }
        }
        assert_eq!(pairs, plan.twotips.len(), "{}", plan.id);
        for t in &plan.twotips {
            let (x, x2) = pair_in(&run, t.slot);
            let votes = |id: &Id| {
                let h = header(&run, id);
                heartwood_finality::HeaderVotes {
                    height: h.height,
                    producer: heartwood_difftest::lockstep::finality_cmd::account(h.producer),
                    max_height_previously_forged: h.mhpf,
                    max_height_prevoted: h.mhp,
                    block_id: heartwood_crypto::blocks::BlockId::from_bytes(*id),
                }
            };
            let (a, b) = (votes(&x), votes(&x2));
            assert_eq!(
                heartwood_finality::contradicting(&a, &b),
                heartwood_finality::contradicting(&b, &a)
            );
        }
    }
}

/// A plan whose two-tip names another producer than the slot's is refused before anything runs,
/// and so are the other plain values the format does not take.
#[test]
fn a_plan_naming_another_producer_than_the_slot_s_is_refused() {
    let good = json!({"format": "heartwood-fin-twotip/1", "id": "T", "title": "t", "rounds": 2,
        "seats": 4, "twotips": [{"slot": 5, "producer": 2, "sibling": true, "child_on_second": false}]});
    assert!(plan_of(&good).is_ok());
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        edit(&mut v);
        plan_of(&v).expect_err("refused")
    };
    assert!(
        refused(&|v| v["twotips"][0]["producer"] = json!(3))
            .contains("names producer 3 for slot 5, whose producer is 2")
    );
    assert!(refused(&|v| v["rounds"] = json!(6)).contains("1 to 5 rounds"));
    assert!(refused(&|v| v["seats"] = json!(5)).contains("4, 7, 10 or 53"));
    assert!(refused(&|v| v["twotips"][0]["slot"] = json!(0)).contains("outside the slots"));
    assert!(refused(&|v| v["twotips"][0]["slot"] = json!(8)).contains("outside the slots"));
    assert!(refused(&|v| v["voters"] = json!([1, 3])).contains("not among the voters"));
    assert!(refused(&|v| v["voters"] = json!([1, 1, 2])).contains("each once"));
    assert!(refused(&|v| v["format"] = json!("heartwood-fin-twotip/2")).contains("format"));
    assert!(refused(&|v| v["expect"] = json!({})).contains("not a member"));
    assert!(refused(&|v| v["twotips"][0]["at"] = json!(1)).contains("not a member"));
    assert!(
        refused(&|v| {
            v["twotips"]
                .as_array_mut()
                .expect("a list")
                .push(json!({"slot": 5, "producer": 2, "sibling": false, "child_on_second": false}))
        })
        .contains("two two-tips name one slot")
    );
    // a second header on the parent's parent of a first that stands on the genesis block: no such parent
    let first_slot = json!({"format": "heartwood-fin-twotip/1", "id": "T", "title": "t", "rounds": 1,
        "seats": 4, "twotips": [{"slot": 1, "producer": 2, "sibling": false, "child_on_second": false}]});
    let plan = plan_of(&first_slot).expect("the plan reads");
    assert!(
        twotip_run(&plan, Mutation::None)
            .expect_err("no parent's parent")
            .contains("genesis block, which has no parent")
    );
}

/// The kill: a view that does not demote differs from the reference at the delivery of the first
/// second header (TT-01, slot 60), in the member `demotion`, and the difference names the operation.
#[test]
fn the_comparison_fails_when_the_view_does_not_demote() {
    let plan = plan_file("twotip-plan.json");
    let run = twotip_run(&plan, Mutation::NoDemotion).expect("the run");
    let reference = run_reference(&reference_request(&run)).expect("the reference");
    let diff = differences(&run, &reference);
    let first = diff.first().expect("a difference");
    let (_, x2) = pair_in(&run, 60);
    let at = run
        .ops
        .iter()
        .position(|op| matches!(op, Op::Deliver { id, .. } if *id == x2))
        .expect("delivered");
    assert!(
        first.starts_with(&format!(
            "operation {at} (delivery to view 0 of slot 60, producer 8"
        )),
        "{first}"
    );
    assert!(
        first.contains("demotion: Rust null reference [1,\"parent\"]"),
        "{first}"
    );
}

/// The ids are plain values: the genesis block's, then a header's from its slot, producer and
/// height, the second of a slot told apart by one byte.
#[test]
fn the_ids_are_plain_values() {
    assert_eq!(GENESIS[0], b'G');
    let a = header_id(false, 60, 8, 50);
    let b = header_id(true, 60, 8, 50);
    assert_ne!(a, b);
    assert_eq!(&a[2..], &b[2..]);
}

/// Partition chains (5 rounds, a 3-round partition from round 2): both sides agree on every record
/// of both views, no view ever stands on a chain without its finalized block, and a side whose
/// floor rose above the fork during the partition refuses the other side's branch at the heal and
/// keeps its chain, while the other side takes back no more than its tip above its floor.
#[test]
fn the_partition_fork_is_never_taken_below_the_finalized_height() {
    let mut refused_somewhere = 0;
    for index in 0..6 {
        let (name, note) = compare_partition("T", index, 5, 3).unwrap_or_else(|e| panic!("{e}"));
        let run =
            partition_run(&partition_draw("T", index, 5, 3), Mutation::None).expect("the run");
        let p = partition_facts(&run).expect("the facts");
        for k in 0..2 {
            let (tip, floor) = p.before[k];
            if floor > p.fork {
                assert!(
                    p.refused[k] > 0,
                    "{name}: view {k} refuses the other branch: {note}"
                );
                assert_eq!(p.reverted[k], 0, "{name}: view {k} keeps its chain: {note}");
                refused_somewhere += 1;
            }
            assert!(p.reverted[k] <= tip - floor, "{name}: {note}");
        }
    }
    assert!(refused_somewhere > 0, "some draw finalizes above the fork");
}

/// The draws of the batch are the seats, the side and the misses of each index, and the partition's
/// shape is checked: at least one round after it.
#[test]
fn a_partition_needs_a_round_after_it() {
    let draw = partition_draw("T", 0, 4, 3);
    assert!(
        partition_run(&draw, Mutation::None)
            .expect_err("refused")
            .contains("leaves no round after it")
    );
    let draw = partition_draw("T", 0, 6, 3);
    assert!(
        partition_run(&draw, Mutation::None)
            .expect_err("refused")
            .contains("1 to 5 rounds")
    );
}

// ---------------------------------------------------------------------------------------------
// Two forgers on one key (TT-04)

fn tt04() -> TreeRun {
    twotip_run(&plan_file("tt-04-two-forgers.json"), Mutation::None).expect("TT-04")
}

/// The one header made in `slot` and the record that signed it.
fn made_in(run: &TreeRun, slot: u32) -> (Header, Forger) {
    let made: Vec<(Header, Forger)> = run
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Make { header, forger, .. } if header.slot == slot => Some((*header, *forger)),
            _ => None,
        })
        .collect();
    assert_eq!(made.len(), 1, "slot {slot} has one header");
    made[0]
}

fn forger_of(run: &TreeRun, id: &Id) -> Forger {
    run.ops
        .iter()
        .find_map(|op| match op {
            Op::Make { header, forger, .. } if header.id == *id => Some(*forger),
            _ => None,
        })
        .expect("a header made")
}

/// TT-04, slot 9: the first header by the first forger, the second on the parent's parent by the
/// second forger, whose record starts from the chain of that parent (its `MHPF` is the producer's
/// latest header there). The pair demotes the first to its parent, so the first leaves the chain. The
/// producer's next slot (16) is signed by the second forger: `MHPF` = its record, the second's height,
/// one below the first's, so the header contradicts the first (section 8, condition 2): a new pair
/// across slots. It is no pair of the pair book (another slot), the view takes it by the fork choice
/// and nothing is demoted; both sides name the contradiction. The slot after (23) is the second
/// forger's again: its record holds the slot-16 height, and the header contradicts nothing.
#[test]
fn the_next_block_of_a_second_forger_is_the_second_member_of_a_new_pair() {
    let run = tt04();
    compare_run(&run).expect("the two sides agree");
    let (x, y) = pair_in(&run, 9);
    let (hx, hy) = (header(&run, &x), header(&run, &y));
    assert_eq!(forger_of(&run, &x), Forger::First);
    assert_eq!(forger_of(&run, &y), Forger::Second);
    assert_eq!(hy.height + 1, hx.height, "on the parent's parent");
    assert_eq!(hy.mhpf, run.views[0].latest_own(&hy.parent, 3));
    assert_eq!(
        hy.mhpf, hx.mhpf,
        "both records give the producer's latest header here"
    );
    assert_eq!(delivery(&run, &y)["demotion"], json!([1, "parent"]));
    assert!(
        !run.views[0].chain().contains(&x),
        "the first left the chain"
    );

    let (z, forger) = made_in(&run, 16);
    assert_eq!((z.producer, forger), (3, Forger::Second));
    assert_eq!(z.mhpf, hy.height, "the second forger's record");
    assert!(z.mhpf < hx.height && hx.height < z.height);
    assert_eq!(contradiction(&hx, &z), Some("OverlappingVotes"));
    assert_eq!(contradiction(&z, &hx), Some("OverlappingVotes"));
    assert_eq!(contradiction(&hy, &z), None);
    let d = delivery(&run, &z.id);
    assert_eq!(d["pair"], Value::Null, "another slot: no pair of the book");
    assert_eq!(d["fork"], "TakeCandidate");
    assert_eq!(d["demotion"], Value::Null);
    assert_eq!(
        d["contradicts"],
        json!([[hex::encode(&x), "OverlappingVotes"]])
    );
    assert!(run.views[0].chain().contains(&z.id));

    let (w, forger) = made_in(&run, 23);
    assert_eq!((w.producer, forger), (3, Forger::Second));
    assert_eq!(w.mhpf, z.height, "the second forger's record");
    assert_eq!(delivery(&run, &w.id)["contradicts"], json!([]));
}

/// The headers of a run with two forgers that a forger signed with a record below the producer's
/// latest header on the branch it extends: `(slot, forger, record, own_latest)`. A forger in that
/// state sees a block of its key that it did not sign; `docs/finality.md` section 12 has it refuse
/// to forge until a confirmation, so a plan that names such a header shows one the forger service
/// does not sign. A forger's record is the height of the last header it signed in the run; its first
/// header in the run is not judged (the first forger's record is the producer's before the pair, the
/// second forger's starts from the chain it extends).
fn signed_below_the_chain(run: &TreeRun) -> Vec<(u32, Forger, u32, u32)> {
    let mut records: Vec<((u32, Forger), u32)> = Vec::new();
    let mut found = Vec::new();
    for op in &run.ops {
        let Op::Make { header, forger, .. } = op else {
            continue;
        };
        if *forger == Forger::Only {
            continue;
        }
        let key = (header.producer, *forger);
        let own_latest = run.views[0].latest_own(&header.parent, header.producer);
        match records.iter_mut().find(|(k, _)| *k == key) {
            Some((_, record)) => {
                if *record < own_latest {
                    found.push((header.slot, *forger, *record, own_latest));
                }
                *record = header.height;
            }
            None => records.push((key, header.height)),
        }
    }
    found
}

/// Every plan file with two forgers holds only headers the forger service signs: no forger signs
/// with a record below its key's latest header on the chain. The check can fail: TT-04's slot 9 with
/// `later` naming the first forger after the second has the first forger sign slot 23 with a record
/// at its slot-9 height, below the slot-16 header of the second forger on the chain.
#[test]
fn no_forger_of_a_plan_file_signs_below_its_key_s_latest_block_on_the_chain() {
    let mut with_two = 0;
    for plan in load_plans(&plan_dir()).expect("the plans") {
        if !plan.twotips.iter().any(|t| t.second_forger) {
            continue;
        }
        with_two += 1;
        let run = twotip_run(&plan, Mutation::None).expect("the run");
        assert_eq!(signed_below_the_chain(&run), [], "{}", plan.id);
    }
    assert!(with_two > 0, "a plan file with two forgers");

    let mut plan = plan_file("tt-04-two-forgers.json");
    let slot_9 = plan
        .twotips
        .iter_mut()
        .find(|t| t.slot == 9)
        .expect("the two-tip of slot 9");
    assert_eq!(slot_9.later, [Forger::Second], "the default");
    slot_9.later = vec![Forger::Second, Forger::First];
    let run = twotip_run(&plan, Mutation::None).expect("the run");
    let (x, _) = pair_in(&run, 9);
    let first = header(&run, &x).height;
    let (z, _) = made_in(&run, 16);
    assert!(first < z.height);
    assert_eq!(
        signed_below_the_chain(&run),
        [(23, Forger::First, first, z.height)]
    );
}

/// TT-04, slot 19: a sibling pair with two forgers. The second forger's record holds the first's
/// height, so its next header (slot 26) contradicts neither member: no new pair.
#[test]
fn a_sibling_pair_of_two_forgers_makes_no_new_pair() {
    let run = tt04();
    let (x, y) = pair_in(&run, 19);
    let (hx, hy) = (header(&run, &x), header(&run, &y));
    assert_eq!(
        (hx.parent, hx.height, hx.mhpf),
        (hy.parent, hy.height, hy.mhpf)
    );
    let (z, forger) = made_in(&run, 26);
    assert_eq!((z.producer, forger), (6, Forger::Second));
    assert_eq!(z.mhpf, hy.height);
    assert_eq!(delivery(&run, &z.id)["contradicts"], json!([]));
}

/// TT-04, slot 24: a pair on the parent's parent whose second gets the next header. The second stays
/// on the chain, the first leaves it, and the second forger's next header (slot 31) carries the
/// second's height: a new pair with the first, named by both sides, taken by the fork choice.
#[test]
fn a_parent_s_parent_pair_with_a_child_on_the_second_makes_a_new_pair_too() {
    let run = tt04();
    let (x, y) = pair_in(&run, 24);
    let view = &run.views[0];
    assert!(view.chain().contains(&y) && !view.chain().contains(&x));
    let (z, forger) = made_in(&run, 31);
    assert_eq!((z.producer, forger), (4, Forger::Second));
    assert_eq!(z.mhpf, header(&run, &y).height);
    let d = delivery(&run, &z.id);
    assert_eq!(d["fork"], "TakeCandidate");
    assert_eq!(d["demotion"], Value::Null);
    assert_eq!(
        d["contradicts"],
        json!([[hex::encode(&x), "OverlappingVotes"]])
    );
}

/// The plans of one forger per producer run as before: their requests name no forger and no
/// contradiction across slots, and their records carry none.
#[test]
fn the_plans_of_the_convention_run_unchanged() {
    for plan in load_plans(&plan_dir()).expect("the plans") {
        if plan.twotips.iter().any(|t| t.second_forger) {
            continue;
        }
        let run = twotip_run(&plan, Mutation::None).expect("the run");
        assert!(!run.cross, "{}", plan.id);
        let request = reference_request(&run);
        assert!(request.get("cross").is_none(), "{}", plan.id);
        for op in request["ops"].as_array().expect("ops") {
            if op[0] == "make" {
                assert_eq!(op.as_array().map(Vec::len), Some(4), "{}: {op}", plan.id);
            }
        }
        assert!(
            run.records.iter().all(|r| r.get("contradicts").is_none()),
            "{}",
            plan.id
        );
        assert!(
            run.ops
                .iter()
                .all(|op| !matches!(op, Op::Make { forger, .. } if *forger != Forger::Only))
        );
    }
}

/// The kills by configuration of the reference's request: told nothing of the forgers, the reference
/// takes the convention (the highest height the producer signed) and differs first at the second
/// forger's next header (slot 16) in its `MHPF`; told nothing of the contradictions across slots, its
/// records lack them and differ at that header's delivery.
#[test]
fn the_reference_without_the_two_records_differs_at_the_second_forger_s_next_header() {
    let run = tt04();
    let (z, _) = made_in(&run, 16);
    let at = |id: &Id, make: bool| {
        run.ops
            .iter()
            .position(|op| match op {
                Op::Make { header, .. } => make && header.id == *id,
                Op::Deliver { id: d, .. } => !make && d == id,
            })
            .expect("an operation")
    };
    let mut request = reference_request(&run);
    for op in request["ops"].as_array_mut().expect("ops") {
        if let Some(list) = op.as_array_mut()
            && list.len() == 5
        {
            list.pop();
        }
    }
    let diff = differences(&run, &run_reference(&request).expect("the reference"));
    let first = diff.first().expect("a difference");
    assert!(
        first.starts_with(&format!(
            "operation {} (make on view 0: slot 16",
            at(&z.id, true)
        )),
        "{first}"
    );
    assert!(
        first.contains(&format!("mhpf: Rust {} reference {}", z.mhpf, z.mhpf + 1)),
        "{first}"
    );
    let mut request = reference_request(&run);
    request.as_object_mut().expect("an object").remove("cross");
    let diff = differences(&run, &run_reference(&request).expect("the reference"));
    assert!(
        diff.iter().any(
            |l| l.starts_with(&format!("operation {} (", at(&z.id, false)))
                || l.contains("contradicts")
        ),
        "{diff:?}"
    );
}

/// The members of a two-tip with a second forger: `later` only with `second_forger`, a non-empty
/// list of `first` and `second`; a producer with two forgers has one two-tip in a plan.
#[test]
fn the_two_forger_members_are_checked() {
    let good = json!({"format": "heartwood-fin-twotip/1", "id": "T", "title": "t", "rounds": 3,
        "seats": 4, "twotips": [{"slot": 5, "producer": 2, "sibling": false, "child_on_second": false,
        "second_forger": true, "later": ["second", "first"]}]});
    let plan = plan_of(&good).expect("the plan reads");
    assert_eq!(plan.twotips[0].later, [Forger::Second, Forger::First]);
    assert_eq!(plan.twotips[0].later_forger(5), Forger::First);
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        edit(&mut v);
        plan_of(&v).expect_err("refused")
    };
    assert!(
        refused(&|v| v["twotips"][0]["second_forger"] = json!(false))
            .contains("without a second forger")
    );
    assert!(refused(&|v| v["twotips"][0]["later"] = json!([])).contains("non-empty list"));
    assert!(refused(&|v| v["twotips"][0]["later"] = json!(["third"])).contains("\"first\" or"));
    assert!(
        refused(&|v| v["twotips"][0]["second_forger"] = json!("yes")).contains("true or false")
    );
    assert!(
        refused(&|v| {
            v["twotips"]
                .as_array_mut()
                .expect("a list")
                .push(json!({"slot": 9, "producer": 2, "sibling": true, "child_on_second": false}))
        })
        .contains("one two-tip in a plan")
    );
    let mut default = good.clone();
    default["twotips"][0]
        .as_object_mut()
        .expect("an object")
        .remove("later");
    let plan = plan_of(&default).expect("the plan reads");
    assert_eq!(plan.twotips[0].later, [Forger::Second]);
    let run = twotip_run(&plan, Mutation::None).expect("the run");
    compare_run(&run).expect("the two sides agree");
}
