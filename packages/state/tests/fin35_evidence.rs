//! Evidence on chains of real blocks by slot that enforce finality (`docs/finality.md` 9.3,
//! `operations.md` 7.14, `economics.md`): four seats, an election check every round, a jail of one
//! check (`J = 1`) and a withheld period of three rounds (`R = 3`).
//!
//! A double sign is two legal blocks of one producer for one slot (one carries a transaction the
//! other does not), the first applied; the next producer carries the `EVIDENCE` of the two headers,
//! each signed once by the double signer's consensus key with the production signer. Every block is
//! made by the production builders and judged by the real handlers; the blocks that the rules
//! refuse (two `EVIDENCE` against one accused, an `EVIDENCE` against a jailed accused, a withheld
//! producer's block with the full payout) are assembled from valid transactions, nothing edited
//! after signing. No byte or signature is altered.

mod fin12_world;

use fin12_world::{Stored, World};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_finality::set_change::CheckOutcome;
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::PenaltyRecord;
use heartwood_state::machine::Applied;

const JAIL: u32 = 1;
const WITHHELD: u32 = 3;
const SEATS: u32 = 4;

fn world(voters: usize, spare: usize) -> World {
    World::penalized(4, voters, spare, 1, (JAIL, WITHHELD))
}

/// The double sign of the producer of `slot`: the block applied (empty) and the other one (a vote
/// of voter 0 for the producer).
fn double_sign(world: &mut World, slot: u32) -> (Address, Stored, Stored) {
    let producer = world.producer_of(slot);
    let vote = world.vote(0, &world.name_of(&producer));
    let applied = world.block_by(slot, producer, Vec::new());
    let other = world.block_by(slot, producer, vec![vote]);
    world.step_block(applied.clone());
    (producer, applied, other)
}

/// The `EVIDENCE` of `a` and `b` signed by `producer`'s registration key.
fn evidence(world: &World, producer: &Address, a: &Stored, b: &Stored) -> Transaction<Operation> {
    world.evidence(a, b, &world.consensus[producer])
}

/// A double sign in `slot` and its evidence carried in `slot + 1`; answers the accused and what the
/// evidence block reported.
fn penalize(world: &mut World, slot: u32) -> (Address, Applied) {
    let (accused, a, b) = double_sign(world, slot);
    let tx = evidence(world, &accused, &a, &b);
    let applied = world.step(slot + 1, vec![tx]);
    (accused, applied)
}

fn burned(world: &World) -> Amount {
    (world.state.ledger().supply().get(&AssetId::ROOT))
        .expect("ROOT")
        .burned
}

fn refusal(result: Result<Applied, ApplyError<heartwood_transactions::errors::TxError>>) -> String {
    match result {
        Err(ApplyError::Transaction { error, .. }) => error.code().unwrap_or("unjudged").into(),
        Err(other) => format!("{other}"),
        Ok(_) => "applied".into(),
    }
}

#[test]
fn jail_and_withhold_in_replay() {
    let mut world = world(3, 0);
    world.step(1, Vec::new());
    let (accused, applied) = penalize(&mut world, 2);
    assert_eq!(applied.penalized, [accused]);
    let round = world.state.round().number();
    assert_eq!(round, 1);
    let rules = world.state.rules().expect("enforced");
    assert_eq!(
        rules.penalty(&accused).copied(),
        Some(PenaltyRecord {
            jail_end: round + 1 + JAIL,
            withheld_until: round + WITHHELD,
            evidence_height: world.state.height(),
            last_round: round,
        })
    );
    assert_eq!(rules.penalties().pairs_of(&accused).count(), 1);
    // No account changes for the evidence: the block's payout is its producer's as for any block.
    assert_eq!(applied.economics.withheld, Amount::ZERO);
    // The replay from the genesis block holds the same book.
    let mut replayed = world.genesis.clone();
    for (i, block) in world.blocks.iter().enumerate() {
        world.apply_to(&mut replayed, block).expect("replayed");
        assert_eq!(replayed, world.history[i + 1], "height {}", i + 2);
    }
}

/// A jailed seated validator leaves at the next election check, with priority, when an eligible
/// validator can enter: the change recorded names it.
#[test]
fn the_jailed_validator_leaves_at_the_next_check() {
    let mut world = world(4, 1);
    let mut votes: Vec<_> = (0..4)
        .map(|i| world.vote(i, &world.name_of(&world.validators[i].address)))
        .collect();
    votes.push(world.register(0, "spareone"));
    world.step(1, votes);
    // Round 2 opens: every seated validator outranks the new one; nothing changes.
    let opened = world.step(4, Vec::new());
    let check = opened.set_change.expect("a check").check;
    assert_eq!(check, CheckOutcome::Unchanged);
    let (accused, _) = penalize(&mut world, 5);
    let opened = world.step(8, Vec::new());
    let check = opened.set_change.expect("a check").check;
    assert_eq!(
        check.change(),
        Some((accused, world.spare[0].address)),
        "{check:?}"
    );
}

/// With no validator to enter, the jailed validator keeps its seat and the check names it (the
/// operator alert); its blocks above the evidence height and below the withheld bound pay its share
/// of the reward to the burned counter, its fees to it. A block of it that pays the full reward is
/// refused (`bad_economics`).
#[test]
fn a_kept_jailed_validator_forges_withheld_and_alerts() {
    let mut world = world(3, 0);
    let (accused, _) = penalize(&mut world, 1);
    let r = world.state.round().number();
    // The accused's slot in the next round, by the state's plan of it.
    let first = r * SEATS;
    let slot = (first..first + SEATS)
        .find(|s| world.producer_of(*s) == accused)
        .expect("a slot of the accused");
    let mut checks = Vec::new();
    for earlier in first..slot {
        checks.push(world.step(earlier, Vec::new()).set_change);
    }
    assert!(world.withheld(slot, &accused));
    let full = world.block_paying(slot, accused, Vec::new(), false);
    let mut refused = world.state.clone();
    let verdict = world.apply_to(&mut refused, &full);
    assert!(
        matches!(verdict, Err(ApplyError::Refused(ref r)) if r.code() == "bad_economics"),
        "{verdict:?}"
    );
    let before = burned(&world);
    let applied = world.step(slot, Vec::new());
    checks.push(applied.set_change.clone());
    assert_eq!(applied.economics.withheld, applied.economics.reward);
    assert_eq!(applied.economics.forger_payout, Amount::ZERO);
    assert_eq!(
        burned(&world),
        before.checked_add(applied.economics.reward).unwrap()
    );
    // The round start kept it, for lack of an entrant, and named it.
    let check = (checks.into_iter().flatten().next())
        .expect("the opening block's check")
        .check;
    assert_eq!(check.kept_jailed(), [accused]);
}

/// The withheld period ends at round `r + R`: the accused's first block in that round pays it the
/// full reward again.
#[test]
fn the_withheld_period_ends_at_r_plus_r() {
    let mut world = world(3, 0);
    let (accused, _) = penalize(&mut world, 1);
    let r = world.state.round().number();
    let mut withheld_seen = false;
    let mut slot = world.tip_slot() + 1;
    loop {
        let round = world.round_of_slot(slot);
        let producer = world.producer_of(slot);
        let applied = world.step(slot, Vec::new());
        if producer == accused {
            let withheld = applied.economics.withheld != Amount::ZERO;
            assert_eq!(withheld, round < r + WITHHELD, "round {round}");
            withheld_seen |= withheld;
            if round >= r + WITHHELD {
                break;
            }
        }
        slot += 1;
        assert!(
            round <= r + WITHHELD + 1,
            "the accused forged in round r + R"
        );
    }
    assert!(withheld_seen);
}

#[test]
fn revert_restores_the_bounds_and_removes_the_pair() {
    let mut world = world(3, 0);
    let before_evidence = {
        let (accused, a, b) = double_sign(&mut world, 1);
        let before = world.state.clone();
        let tx = evidence(&world, &accused, &a, &b);
        world.step(2, vec![tx]);
        (accused, before)
    };
    let (accused, before) = before_evidence;
    let mut state = world.state.clone();
    state.revert_last_block().expect("reverted");
    assert_eq!(state, before);
    let rules = state.rules().expect("enforced");
    assert!(rules.penalty(&accused).is_none());
    assert_eq!(rules.penalties().pairs_of(&accused).count(), 0);
}

/// Two `EVIDENCE` of one incident against one accused in one block: the block is refused, the
/// second naming `evidence_accused_twice`. After the first is applied, the second in a later block
/// is refused while the accused is jailed.
#[test]
fn a_block_with_a_refused_evidence_is_refused() {
    let mut world = world(3, 0);
    let producer = world.producer_of(1);
    let votes: Vec<_> = (0..2)
        .map(|i| world.vote(i, &world.name_of(&producer)))
        .collect();
    let a = world.block_by(1, producer, Vec::new());
    let b = world.block_by(1, producer, vec![votes[0].clone()]);
    let c = world.block_by(1, producer, vec![votes[1].clone()]);
    world.step_block(a.clone());
    let (first, second) = (
        evidence(&world, &producer, &a, &b),
        evidence(&world, &producer, &a, &c),
    );
    let both = world.block_at(2, vec![first.clone(), second.clone()]);
    let mut state = world.state.clone();
    assert_eq!(
        refusal(world.apply_to(&mut state, &both)),
        "evidence_accused_twice"
    );
    assert_eq!(state, world.state, "a refused block changes nothing");
    world.step(2, vec![first]);
    let later = world.block_at(3, vec![second]);
    let mut state = world.state.clone();
    assert_eq!(
        refusal(world.apply_to(&mut state, &later)),
        "evidence_accused_jailed"
    );
}

/// The records a store keeps of an enforcing chain read back to the running state after every
/// block (`docs/spec/state.md`, the store records of a chain that enforces finality): the votes and
/// a registration of round 1, a consensus-key update enacted by the start of round 2, a double sign
/// and its evidence, the jailed validator's change at the next check, and the rounds after it. At
/// every height the state imported from the exported records equals the running one, digest
/// included; the tip's validator and key-index records carry the penalty with its pair and the
/// replaced key with its bytes; and the state imported at the tip goes back to the genesis block
/// through the undo records read back from their bytes.
#[test]
fn the_stored_records_of_an_enforcing_chain_read_back_after_every_block() {
    use heartwood_state::digest::csd2;
    use heartwood_state::persist::{
        StoreForms, decode_block_undo, encode_block_undo, encode_key_entry, encode_validator,
        export_records, import_records,
    };
    let mut world = world(4, 1);
    let accused = world.producer_of(2);
    let rotating = (world.validators.iter().map(|v| v.address))
        .find(|v| *v != accused)
        .expect("another validator");
    let old = (world.state.ledger().validators().get(&rotating))
        .expect("a validator")
        .keys
        .consensus
        .clone();
    let mut txs: Vec<_> = (0..4)
        .map(|i| world.vote(i, &world.name_of(&world.validators[i].address)))
        .collect();
    txs.push(world.register(0, "spareone"));
    txs.push(world.key_update(&rotating).0);
    world.step(1, txs);
    let (penalized, _) = penalize(&mut world, 2);
    assert_eq!(penalized, accused);
    for slot in 4..14 {
        world.step(slot, Vec::new());
    }
    let tip = world.state.clone();
    let rules = tip.rules().expect("an enforced chain");
    let history = rules.penalties().history_of(&rotating).expect("a history");
    assert_eq!(history.entries.len(), 1, "the key update was enacted");
    assert!(rules.penalty(&accused).is_some());
    assert!(
        rules
            .penalties()
            .history_of(&world.spare[0].address)
            .is_some()
    );
    let forms = StoreForms::of(&world.milestones).expect("the forms");
    for state in &world.history {
        let records = export_records(state).expect("the records");
        let back = import_records(&records, &forms)
            .unwrap_or_else(|error| panic!("height {}: {error}", state.height()));
        assert_eq!(&back, state, "height {}", state.height());
        assert_eq!(
            csd2(&back).expect("a digest"),
            csd2(state).expect("a digest")
        );
    }
    // The tails at the tip: the accused's penalty with its one pair (90 bytes after the record of
    // a chain without the key), the replaced key with its rounds and its bytes.
    let records = export_records(&tip).expect("the records");
    let ledger = tip.ledger();
    let stored = |account: &heartwood_primitives::Address| {
        let (_, bytes) = (records.validators.iter().find(|(a, _)| a == account)).expect("a record");
        let plain = encode_validator(ledger.validators().get(account).expect("a validator"));
        bytes.len() - plain.expect("encoded").len()
    };
    assert_eq!(stored(&accused), 1 + 4 + 1 + 16 + 4 + 64);
    assert_eq!(stored(&rotating), 1 + 4 + 1);
    let kid = old.key_id();
    let (_, bytes) = (records.key_index.iter().find(|(k, _)| *k == kid)).expect("the old key");
    let plain = encode_key_entry(ledger.key_index().memberships(&kid).expect("held"));
    let key_bytes = 1 + old.key.as_bytes().len();
    assert_eq!(
        bytes.len() - plain.expect("encoded").len(),
        1 + 4 + 4 + key_bytes
    );
    // From the state the tip's records give back to the genesis block, through the stored undo
    // records.
    let mut state = import_records(&records, &forms).expect("the import");
    while state.height() > 1 {
        let height = state.height();
        let undo = tip.undo_at(height).expect("held");
        let bytes = encode_block_undo(undo).expect("encoded");
        let read = decode_block_undo(&bytes, height, &forms).expect("decoded");
        state.push_undo(height, read).expect("put back");
        state
            .revert_last_block()
            .expect("a revert through the stored record");
        let want = &world.history[usize::try_from(height - 2).expect("an index")];
        assert_eq!(&state, want, "below {height}");
        let records = export_records(&state).expect("the records");
        assert_eq!(import_records(&records, &forms).expect("the import"), state);
    }
}

/// A change recorded by a check: `(round, leaving, entering)`.
type Change = (u32, Address, Address);

/// The changes a run of empty blocks from `slots` records, with the round of each check:
/// `(round, leaving, entering)`.
fn run_checks(world: &mut World, slots: std::ops::Range<u32>) -> Vec<Change> {
    let mut records = Vec::new();
    for slot in slots {
        let round = world.round_of_slot(slot);
        let opens = round > world.state.round().number();
        let applied = world.step(slot, Vec::new());
        if opens
            && let Some((leaving, entering)) = applied.set_change.and_then(|s| s.check.change())
        {
            records.push((round, leaving, entering));
        }
    }
    records
}

/// Two seated validators double-sign in round 2 and both `EVIDENCE` are carried by one block of
/// round 2, with two registered validators that can enter and a jail of `jail` checks. Answers the
/// two accused (in the order of their slots), their jail end and the changes recorded up to slot
/// `until`.
fn two_accused_together(jail: u32, until: u32) -> ((Address, Address), u32, Vec<Change>) {
    let mut world = World::penalized(4, 4, 2, 1, (jail, WITHHELD));
    let mut txs: Vec<_> = (0..4)
        .map(|i| world.vote(i, &world.name_of(&world.validators[i].address)))
        .collect();
    txs.push(world.register(0, "spareone"));
    txs.push(world.register(1, "sparetwo"));
    world.step(1, txs);
    // Round 2 opens: every seated validator outranks the new ones; nothing changes.
    let opened = world.step(4, Vec::new());
    assert_eq!(
        opened.set_change.expect("a check").check,
        CheckOutcome::Unchanged
    );
    let (first, a1, b1) = double_sign(&mut world, 5);
    let (second, a2, b2) = double_sign(&mut world, 6);
    assert_ne!(first, second);
    let txs = vec![
        evidence(&world, &first, &a1, &b1),
        evidence(&world, &second, &a2, &b2),
    ];
    let applied = world.step(7, txs);
    let mut both = [first, second];
    both.sort();
    assert_eq!(applied.penalized, both);
    let rules = world.state.rules().expect("enforced");
    let jail_end = rules.penalty(&first).expect("a record").jail_end;
    assert_eq!(rules.penalty(&second).expect("a record").jail_end, jail_end);
    assert_eq!(jail_end, 2 + 1 + jail, "jail_end(2) at a cadence of 1");
    let records = run_checks(&mut world, 8..until);
    ((first, second), jail_end, records)
}

/// More jailed seats than the jail has checks (`J = 1`, two accused): one seat changes per check,
/// so the second accused's jail ends before a check can remove it. It is still a seated validator
/// found guilty in its seat, so it must leave at a later check (section 9.3), and neither accused
/// enters again while it is jailed.
#[test]
fn every_jailed_seated_validator_leaves_even_when_its_jail_ends_first() {
    let ((first, second), jail_end, records) = two_accused_together(1, 60);
    let left = |who: Address| {
        records
            .iter()
            .find(|(_, leaving, _)| *leaving == who)
            .copied()
    };
    let (Some(first_out), Some(second_out)) = (left(first), left(second)) else {
        panic!("both accused leave: {records:?}");
    };
    let later = first_out.0.max(second_out.0);
    assert!(
        later >= jail_end,
        "the second leaves at a check after its jail ended: {records:?}"
    );
    for (round, _, entering) in &records {
        if *entering == first || *entering == second {
            assert!(
                *round >= jail_end,
                "an accused enters while jailed: {records:?}"
            );
        }
    }
}

/// The counterpart: with no more jailed seats than the jail has checks (`J = 4`, two accused),
/// each accused leaves at a check while it is still jailed, exactly as the jail alone decides.
#[test]
fn jailed_seats_within_the_jail_leave_while_jailed_as_before() {
    let ((first, second), jail_end, records) = two_accused_together(4, 60);
    for who in [first, second] {
        let out = records
            .iter()
            .find(|(_, leaving, _)| *leaving == who)
            .unwrap_or_else(|| panic!("the accused leaves: {records:?}"));
        assert!(out.0 < jail_end, "it leaves while jailed: {records:?}");
    }
}

/// At a round start that applies a recovery record, the election check reads the seat starts of
/// the tally after the parent (section 9.3), not those of the re-anchored tally. A seated validator
/// accused by evidence at height 5 is kept for lack of an entrant after its jail has ended (it
/// must leave); a validator registers in the block before round 8, and the opening block of round
/// 8 applies a record anchored at the finalized height (above the evidence) that re-seats the same
/// set. The check of that round start records the accused leaving and the new validator entering.
#[test]
fn at_a_recovery_round_start_the_check_reads_seat_starts_from_the_tally_after_the_parent() {
    let mut world = World::penalized(4, 4, 1, 1, (JAIL, WITHHELD));
    let votes: Vec<_> = (0..4)
        .map(|i| world.vote(i, &world.name_of(&world.validators[i].address)))
        .collect();
    world.step(1, votes);
    world.step(4, Vec::new());
    let (accused, _) = penalize(&mut world, 5);
    let rules = world.state.rules().expect("enforced");
    let record = rules.penalty(&accused).copied().expect("a record");
    assert_eq!(record.evidence_height, 5);
    let opener = 4 * 7; // round 8 opens at slot 28
    let mut kept_after_jail = false;
    for slot in world.tip_slot() + 1..opener - 1 {
        let round = world.round_of_slot(slot);
        let opens = round > world.state.round().number();
        let applied = world.step(slot, Vec::new());
        if opens && round >= record.jail_end {
            let check = applied.set_change.expect("a round start").check;
            assert_eq!(check.kept_jailed(), [accused], "round {round}");
            kept_after_jail = true;
        }
    }
    assert!(
        kept_after_jail,
        "a check after the jail kept the seat that must leave"
    );
    let registration = world.register(0, "spareone");
    world.step(opener - 1, vec![registration]);
    let anchor = world.state.finalized_height().expect("a tally");
    assert!(
        anchor > record.evidence_height,
        "the anchor lies above the evidence"
    );
    let id = world.id_at(anchor).expect("the anchor block");
    let mut set: Vec<Address> = world.validators.iter().map(|v| v.address).collect();
    set.sort();
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let list: Vec<String> = set
        .iter()
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    let round = world.round_of_slot(opener);
    let later = format!(
        r#", {{"height": {}, "finality.recovery": {{"round": {round}, "setId": 1,
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        world.state.height() + 1,
        hex(id.as_bytes()),
        list.join(", ")
    );
    let keys = format!(
        r#""finality.fieldsFrom": true, "finality.rulesFrom": true, "finality.electionCheckRounds": 1,
        "finality.jailElectionChecks": {JAIL}, "finality.withheldRounds": {WITHHELD},"#
    );
    let text = fin12_world::milestones_text(world.seats, &keys, &later);
    world.release_file(&text);
    let applied = world.step(opener, Vec::new());
    assert_eq!(applied.recovery.len(), 1);
    assert!(
        applied.recovery.iter().all(|d| d.applied),
        "the record is applied"
    );
    let check = applied.set_change.expect("a round start").check;
    assert_eq!(
        check.change(),
        Some((accused, world.spare[0].address)),
        "anchor {anchor}: {check:?}"
    );
}
