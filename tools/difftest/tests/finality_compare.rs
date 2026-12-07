//! `difftest finality compare`: the finality crate's tally against the finality reference's at every
//! step of abstract chains and of a lockstep chain by slot.
//!
//! The tests write no crafted input: the chains are drawn from seeds or made by the lockstep
//! producer with the production builders, and the one "mutant" is the reference handed the same
//! chain's plain values with one previous forged height changed, which the comparison must report.

use heartwood_crypto::blocks::BlockId;
use heartwood_difftest::lockstep::fin_scenario::{load_dir, scenario_dir};
use heartwood_difftest::lockstep::finality_cmd::{
    Fields, Step, abstract_chain, account, chain_of_run, compare, differences, reference_request,
    run_reference, run_rust,
};
use heartwood_difftest::lockstep::id::{Engine, StateEngine};
use heartwood_difftest::lockstep::slots::{SlotPlan, run_slots};
use heartwood_difftest::n1::bridge::Bridge;
use heartwood_finality::{HeaderVotes, Params, Tally};
use heartwood_primitives::Address;

/// Abstract chains of every profile (4, 7, 10 and 53 seats; offline validators, misses, branch
/// switches, Byzantine producers, low previous forged heights, stalls longer than the reach): the
/// two tallies agree after every header.
#[test]
fn the_crate_and_the_reference_agree_on_abstract_chains() {
    let mut finalized_somewhere = 0;
    for index in 0..24 {
        let chain = abstract_chain("test", index).expect("a chain");
        let note = compare(&chain).unwrap_or_else(|e| panic!("{}: {e}", chain.name));
        if !note.contains("nothing finalized") {
            finalized_somewhere += 1;
        }
    }
    assert!(finalized_somewhere >= 12, "most chains finalize something");
}

/// Two stall chains of seed `RV` (indexes 10 and 186) on which a tally that let a header precommit
/// the height just below its reach differs from the reference (at steps 25 and 33): kept by seed
/// so that the comparison pins step 2's reach floor in every run.
#[test]
fn the_crate_and_the_reference_agree_on_the_chains_that_reach_the_precommit_floor() {
    for index in [10, 186] {
        let chain = abstract_chain("RV", index).expect("a chain");
        assert_eq!(chain.name, format!("abstract-RV-{index}"));
        compare(&chain).unwrap_or_else(|e| panic!("{}: {e}", chain.name));
    }
}

/// The abstract chains of index 6 modulo 8 end a stall on the reach: before the header of the
/// first validator that comes back with its latest block older than the reach, the height just
/// below that header's reach holds `T - 1` prevotes, every height above it fewer, and the expected
/// prevoted height is below it; after the header the expected height has not moved. The chains
/// agree with the reference at every step.
#[test]
fn the_stalls_that_end_on_the_reach_return_at_the_boundary() {
    for index in [6, 14, 22, 30, 38] {
        let chain = abstract_chain("reach", index).expect("a chain");
        compare(&chain).unwrap_or_else(|e| panic!("{}: {e}", chain.name));
        let members: Vec<Address> = chain.members.iter().map(|m| account(*m)).collect();
        let mut t = Tally::anchored(&chain.params, chain.anchor, &members).expect("the anchor");
        let (w, threshold) = (chain.params.reach, u32::from(chain.params.threshold));
        let mut last = std::collections::BTreeMap::new();
        let mut checked = false;
        for step in &chain.steps {
            let Step::Apply {
                producer,
                mhpf,
                mhp,
            } = *step
            else {
                panic!("{}: a stall chain changes no seat", chain.name)
            };
            let h = t.tip() + 1;
            let returning = last.get(&producer).is_some_and(|l| l + w < h);
            if returning && !checked {
                let below = h - w - 1;
                let expected = t.expected_max_height_prevoted();
                assert!(expected < below, "{}", chain.name);
                for (j, prevotes, _) in t.window() {
                    match j.cmp(&below) {
                        std::cmp::Ordering::Less => panic!("{}: {j} kept", chain.name),
                        std::cmp::Ordering::Equal => assert_eq!(prevotes, threshold - 1),
                        std::cmp::Ordering::Greater => assert!(prevotes < threshold - 1),
                    }
                }
                assert_eq!(
                    t.window().next().map(|x| x.0),
                    Some(below),
                    "{}",
                    chain.name
                );
                t.apply(&header_votes(&t, producer, mhpf, mhp))
                    .expect("the returning header");
                assert_eq!(t.expected_max_height_prevoted(), expected, "{}", chain.name);
                checked = true;
            } else {
                t.apply(&header_votes(&t, producer, mhpf, mhp))
                    .expect("a header");
            }
            last.insert(producer, h);
        }
        assert!(
            checked,
            "{}: a validator came back after the reach",
            chain.name
        );
    }
}

fn header_votes(t: &Tally, producer: u32, mhpf: u32, mhp: u32) -> HeaderVotes {
    HeaderVotes {
        height: t.tip() + 1,
        producer: account(producer),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: BlockId::from_bytes([0; 32]),
    }
}

/// Abstract chains of the plain shape change seats at round starts (new accounts and accounts that
/// left earlier): the two tallies agree after every step, the seat changes included, and taking
/// every step back gives the state before it, the seat records included.
#[test]
fn the_crate_and_the_reference_agree_across_seat_changes() {
    let (mut seat_steps, mut returns, mut finalized_somewhere) = (0, 0, 0);
    for index in (0..80).step_by(4) {
        let chain = abstract_chain("seats", index).expect("a chain");
        let note = compare(&chain).unwrap_or_else(|e| panic!("{}: {e}", chain.name));
        if !note.contains("nothing finalized") {
            finalized_somewhere += 1;
        }
        let mut seen: Vec<u32> = chain.members.clone();
        let members: Vec<Address> = chain.members.iter().map(|m| account(*m)).collect();
        let mut t = Tally::anchored(&chain.params, chain.anchor, &members).expect("the anchor");
        let mut states = vec![t.clone()];
        let mut undos = Vec::new();
        for step in &chain.steps {
            let undo = match *step {
                Step::Apply {
                    producer,
                    mhpf,
                    mhp,
                } => t.apply(&HeaderVotes {
                    height: t.tip() + 1,
                    producer: account(producer),
                    max_height_previously_forged: mhpf,
                    max_height_prevoted: mhp,
                    block_id: BlockId::from_bytes([0; 32]),
                }),
                Step::Seat {
                    leaving,
                    entering,
                    first_height,
                } => {
                    seat_steps += 1;
                    if seen.contains(&entering) {
                        returns += 1;
                    }
                    seen.push(entering);
                    // a seat change lands at a round start: the entrant votes from the next height
                    assert_eq!(first_height, t.tip() + 1, "{}", chain.name);
                    t.seat_change(account(leaving), account(entering), first_height)
                }
            };
            undos.push(undo.expect("a step the chain holds"));
            states.push(t.clone());
        }
        while let Some(u) = undos.pop() {
            t.revert(u).expect("the last step taken back");
            assert_eq!(
                &t,
                &states[undos.len()],
                "{}: after taking back to step {}",
                chain.name,
                undos.len()
            );
        }
    }
    assert!(seat_steps >= 40, "{seat_steps} seat changes");
    assert!(returns >= 5, "{returns} returning accounts");
    assert!(finalized_somewhere >= 10, "most chains finalize something");
}

fn two_round_plan() -> SlotPlan {
    SlotPlan {
        name: "finality-compare".to_owned(),
        seed: "finality-compare".to_owned(),
        rounds: 2,
        accounts: vec!["a1".to_owned()],
        intents: Vec::new(),
        funding: [("a1".to_owned(), 1_000_000_000_000u128)]
            .into_iter()
            .collect(),
        down: Vec::new(),
        silent: Vec::new(),
        twotips: Vec::new(),
        recoveries: Vec::new(),
    }
}

/// A lockstep chain by slot of two rounds with every validator forging: with the fields an honest
/// forger writes the two tallies agree at every height, the first height above the genesis is
/// final at or before height 121 and every header carries the expected prevoted height; with the
/// fields the stored headers carry (zero before the forger fills them) they agree too, and every
/// header is counted as not carrying it.
#[test]
fn the_crate_and_the_reference_agree_on_a_lockstep_chain() {
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot().expect("the rules model")),
        Box::new(StateEngine::by_slot()),
    ];
    let run = run_slots(&mut e, &two_round_plan()).expect("the chain");
    let params = Params::iceroot();

    let honest = chain_of_run(&run, Fields::Honest, &params).expect("the honest chain");
    let note = compare(&honest).expect("the two tallies agree");
    assert!(
        note.contains(", 0 headers without the expected MHP"),
        "{note}"
    );
    let rust = run_rust(&honest).expect("the Rust side");
    let first = rust
        .iter()
        .position(|a| a.finalized > 1)
        .expect("a height is final within two rounds");
    let at = 2 + first as u32;
    assert!(at <= 121, "first finalization at height {at}: {note}");

    let stored = chain_of_run(&run, Fields::Header, &params).expect("the stored chain");
    assert!(stored.steps.iter().all(|s| matches!(
        s,
        Step::Apply {
            mhpf: 0,
            mhp: 0,
            ..
        } | Step::Seat { .. }
    )));
    let note = compare(&stored).expect("the two tallies agree on the stored fields");
    let headers = stored.steps.len();
    assert!(
        note.contains(&format!(", {headers} headers without the expected MHP")),
        "{note}"
    );

    // The comparison is not blind: the reference handed one previous forged height other than
    // the one the crate applied is reported at that step.
    let mut request = reference_request(std::slice::from_ref(&honest));
    let index = honest
        .steps
        .iter()
        .position(|s| matches!(s, Step::Apply { mhpf, .. } if *mhpf > 0))
        .expect("a second block of some validator");
    request["chains"][0]["steps"][index][2] = serde_json::json!(0);
    let reference = run_reference(&request).expect("the reference");
    let diff = differences(&honest, &rust, &reference[0]);
    assert!(
        diff.first()
            .is_some_and(|d| d.starts_with(&format!("step {index} "))),
        "{diff:?}"
    );

    // The reach of gate A2's sticky-height chains (53, a test value the command takes): the same
    // chain compares like any other.
    let one_round = Params {
        reach: 53,
        ..params
    };
    let chain = chain_of_run(&run, Fields::Honest, &one_round).expect("the chain at reach 53");
    compare(&chain).expect("the two tallies agree at reach 53");
}

/// S-FIN-08 at the reach of gate A2's sticky-height chains (53): the forgers of eighteen seats are
/// off for rounds 2 and 3, 106 slots, longer than the reach, and back in rounds 4 and 5. The two
/// tallies agree at every height, with the fields an honest forger writes and with the fields the
/// stored headers carry; every honest header carries the expected prevoted height; and no header
/// carries a lower MHP than its producer's previous one (the height is sticky across the stall).
#[test]
fn the_eighteen_seat_stall_keeps_the_mhp_sticky_at_reach_53() {
    let scenario = load_dir(&scenario_dir())
        .expect("the scenario files")
        .into_iter()
        .find(|s| s.id == "S-FIN-08")
        .expect("S-FIN-08");
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot().expect("the rules model")),
        Box::new(StateEngine::by_slot()),
    ];
    let run = run_slots(&mut e, &scenario.plan).expect("the chain");
    let reach = Params {
        reach: 53,
        ..Params::iceroot()
    };
    let honest = chain_of_run(&run, Fields::Honest, &reach).expect("the honest chain");
    let note = compare(&honest).expect("the two tallies agree at reach 53");
    assert!(
        note.contains(", 0 headers without the expected MHP"),
        "{note}"
    );
    eprintln!("S-FIN-08 reach 53 honest: {note}");

    // Sticky: along the chain no producer's MHP goes down.
    let mut last = std::collections::BTreeMap::new();
    for step in &honest.steps {
        if let Step::Apply { producer, mhp, .. } = *step {
            let before = last.insert(producer, mhp).unwrap_or(0);
            assert!(
                mhp >= before,
                "validator {producer}: MHP {mhp} after {before}"
            );
        }
    }

    // The stall is longer than the reach: the eighteen validators come back after more than 53
    // heights without a block of their own, and each writes an honest header that both tallies
    // accept (compared above), with an MHP no lower than before.
    let mut height = honest.anchor;
    let mut latest = std::collections::BTreeMap::new();
    let mut returning = std::collections::BTreeSet::new();
    for step in &honest.steps {
        if let Step::Apply { producer, .. } = *step {
            height += 1;
            if let Some(before) = latest.insert(producer, height)
                && height - before > reach.reach
            {
                returning.insert(producer);
            }
        }
    }
    eprintln!("S-FIN-08: validators back after more than the reach: {returning:?}");
    for off in 1..=18 {
        assert!(
            returning.contains(&off),
            "v{off} did not return: {returning:?}"
        );
    }

    // The same chain at the default reach and with the stored fields compares too.
    for (fields, params) in [
        (Fields::Honest, Params::iceroot()),
        (Fields::Header, Params::iceroot()),
        (Fields::Header, reach),
    ] {
        let chain = chain_of_run(&run, fields, &params).expect("the chain");
        compare(&chain).unwrap_or_else(|e| panic!("{fields:?} at {}: {e}", params.reach));
    }
}
