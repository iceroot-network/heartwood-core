//! The finality-gated set change inside the state, on chains by slot built of real blocks (the
//! production builders, valid signatures, the real handlers; the finality fields an honest forger
//! writes): a network of four seats whose first milestone entry sets `finality.rulesFrom` with an
//! election check every round (and every second round), and the same plans on a chain that lifts
//! the fields without enforcing them.
//!
//! At every block that opens a round the test computes from the specification (`docs/finality.md`
//! section 11), on the state before the block: whether the pending change takes effect (the
//! parent's finalized height at or above the election block's height), the seated set and the set
//! sequence after it, and the election check (the ranking of every registered validator by the
//! weights of the votes, computed here from the accounts; eligibility by status; one seat: a
//! seated validator that is not eligible leaves first, the last of them in the ranking, else the
//! lowest-ranked seated validator outside the first `N` eligible, and the highest-ranked eligible
//! validator that is not seated enters). Between consecutive finalized heights the seated sets
//! differ by one seat at most. Nothing here alters a byte or a signature.

mod fin12_world;

use heartwood_state::persist::StoreForms;
use std::collections::BTreeSet;

use fin12_world::World;
use heartwood_crypto::transactions::types::ResignKind;
use heartwood_finality::set_change::{CheckOutcome, Pending};
use heartwood_primitives::{Address, AnySecretKey};
use heartwood_state::State;
use heartwood_state::machine::Applied;
use heartwood_state::persist::{decode_block_undo, encode_block_undo};
use heartwood_state::validators::ValidatorStatus;

/// The specification's one-seat rule on plain values, written here independently of the crate:
/// `(leaving, entering)` or `None`.
fn expected_check(world: &World, before: &State, seated: &[Address]) -> Option<(Address, Address)> {
    let ranking = world.expected_ranking(before);
    let eligible = |a: &Address| {
        before.ledger().validators().get(a).map(|r| r.status) == Some(ValidatorStatus::Active)
    };
    let in_order: Vec<Address> = ranking.iter().filter(|a| eligible(a)).copied().collect();
    let entrant = in_order.iter().find(|a| !seated.contains(a)).copied();
    let position = |a: &Address| ranking.iter().position(|r| r == a).unwrap_or(usize::MAX);
    let ineligible: Vec<Address> = seated.iter().filter(|a| !eligible(a)).copied().collect();
    if let Some(leaving) = ineligible.iter().max_by_key(|a| position(a)) {
        return entrant.map(|entering| (*leaving, entering));
    }
    let top: Vec<Address> = in_order
        .iter()
        .take(usize::from(world.seats))
        .copied()
        .collect();
    let leaving = seated
        .iter()
        .filter(|a| !top.contains(a))
        .max_by_key(|a| position(a))?;
    let entering = top.iter().find(|a| !seated.contains(a))?;
    Some((*leaving, *entering))
}

fn set_of(list: &[Address]) -> BTreeSet<Address> {
    list.iter().copied().collect()
}

fn pending_of(state: &State) -> Option<Pending> {
    state.rules().and_then(|r| r.set_change().pending)
}

/// The chain under test with what the oracle saw.
struct Gated {
    world: World,
    cadence: u32,
    /// (finalized height, seated set) when the finalized height first reached each value.
    snapshots: Vec<(u32, BTreeSet<Address>)>,
    effects: Vec<(u32, Pending)>,
    records: Vec<(u32, Address, Address)>,
    kept_checks: Vec<u32>,
}

impl Gated {
    fn new(seats: u8, voters: usize, spare: usize, cadence: u32) -> Gated {
        let world = World::enforced(seats, voters, spare, cadence);
        let first = set_of(world.state.round().seated());
        Gated {
            world,
            cadence,
            snapshots: vec![(1, first)],
            effects: Vec::new(),
            records: Vec::new(),
            kept_checks: Vec::new(),
        }
    }

    /// Apply the block of `slot` and judge the round start against the specification.
    fn step(
        &mut self,
        slot: u32,
        transactions: Vec<
            heartwood_crypto::transactions::Transaction<
                heartwood_crypto::transactions::types::Operation,
            >,
        >,
    ) -> Applied {
        let before = self.world.state.clone();
        let round = self.world.round_of_slot(slot);
        let opens = round > before.round().number();
        let finalized = before.finalized_height().expect("a tally");
        let pending = pending_of(&before);
        let applied = self.world.step(slot, transactions);
        let after = &self.world.state;
        let height = after.height();
        if !opens {
            assert_eq!(applied.set_change, None, "slot {slot}");
            // A block that opens no round changes no set-change part (its registrations may add
            // to the key history of the penalties' book).
            assert_eq!(
                after.rules().map(|r| r.set_change()),
                before.rules().map(|r| r.set_change()),
                "slot {slot}"
            );
        } else {
            let outcome = applied
                .set_change
                .clone()
                .expect("an outcome at a round start");
            // The effect.
            let mut seated = set_of(before.round().seated());
            let mut sequence = before.set_sequence();
            let due = pending.filter(|p| finalized >= p.election_height);
            if let Some(p) = due {
                assert!(seated.remove(&p.leaving));
                assert!(seated.insert(p.entering));
                sequence += 1;
                self.effects.push((round, p));
            }
            assert_eq!(outcome.effect, due, "slot {slot}");
            assert_eq!(set_of(after.round().seated()), seated, "slot {slot}");
            assert_eq!(after.set_sequence(), sequence, "slot {slot}");
            // The check.
            let still_pending = if due.is_some() { None } else { pending };
            if !round.is_multiple_of(self.cadence) || still_pending.is_some() {
                assert_eq!(outcome.check, CheckOutcome::NotChecked, "slot {slot}");
                assert_eq!(pending_of(after), still_pending, "slot {slot}");
            } else {
                let list: Vec<Address> = seated.iter().copied().collect();
                let want = expected_check(&self.world, &before, &list);
                assert_eq!(outcome.check.change(), want, "slot {slot}");
                match want {
                    Some((leaving, entering)) => {
                        let recorded = Pending {
                            election_height: height,
                            leaving,
                            entering,
                        };
                        assert_eq!(pending_of(after), Some(recorded), "slot {slot}");
                        self.records.push((round, leaving, entering));
                    }
                    None => {
                        assert_eq!(pending_of(after), None, "slot {slot}");
                        if matches!(outcome.check, CheckOutcome::KeptJailed { .. }) {
                            self.kept_checks.push(round);
                        }
                    }
                }
            }
        }
        let now = self.world.state.finalized_height().expect("a tally");
        if self.snapshots.last().map(|s| s.0) != Some(now) {
            self.snapshots
                .push((now, set_of(self.world.state.round().seated())));
        }
        applied
    }

    fn forge(&mut self, slots: std::ops::Range<u32>) {
        for slot in slots {
            self.step(slot, Vec::new());
        }
    }

    /// P-F5 on this chain: between consecutive finalized heights at most one seat differs.
    fn assert_one_seat(&self) {
        for pair in self.snapshots.windows(2) {
            let entering = pair[1].1.difference(&pair[0].1).count();
            assert!(entering <= 1, "{} -> {}", pair[0].0, pair[1].0);
        }
    }
}

/// Two spare validators register in round 1 and are voted into the top four. The election check
/// of round 2 replaces one seat; the change waits until the election block is final at a parent,
/// takes effect at that round start with sequence 1, and the check of the same round start records
/// the second change, which takes effect later with sequence 2. A chain that only lifts the fields
/// seats both at the start of round 2 with sequence 0.
#[test]
fn one_seat_per_check_each_taking_effect_when_its_election_block_is_final() {
    let mut chain = Gated::new(4, 3, 2, 1);
    let first = chain.world.register(0, "spareone");
    let second = chain.world.register(1, "sparetwo");
    chain.step(1, vec![first, second]);
    let votes = vec![
        chain.world.vote(0, "spareone"),
        chain.world.vote(1, "sparetwo"),
    ];
    chain.step(2, votes);
    chain.forge(3..48);
    let w = &chain.world;
    assert_eq!(chain.records.len(), 2, "{:?}", chain.records);
    assert_eq!(chain.records[0].0, 2, "the first check is in round 2");
    assert_eq!(chain.effects.len(), 2, "{:?}", chain.effects);
    assert!(chain.effects[0].0 > 2, "the effect waits for finality");
    assert_eq!(
        chain.records[1].0, chain.effects[0].0,
        "the check of the effect round records the next change"
    );
    assert_eq!(w.state.set_sequence(), 2);
    let spares: BTreeSet<Address> = w.spare.iter().map(|a| a.address).collect();
    assert!(spares.is_subset(&set_of(w.state.round().seated())));
    chain.assert_one_seat();

    // The same plan without enforcement: both seats at once, sequence 0.
    let mut lifted = World::lifted(4, 3, 2);
    let first = lifted.register(0, "spareone");
    let second = lifted.register(1, "sparetwo");
    lifted.step(1, vec![first, second]);
    let votes = vec![lifted.vote(0, "spareone"), lifted.vote(1, "sparetwo")];
    lifted.step(2, votes);
    lifted.step(3, Vec::new());
    let opened = lifted.step(4, Vec::new());
    assert!(opened.set_change.is_none());
    assert!(lifted.state.rules().is_none());
    assert_eq!(lifted.state.set_sequence(), 0);
    let lifted_spares: BTreeSet<Address> = lifted.spare.iter().map(|a| a.address).collect();
    assert!(lifted_spares.is_subset(&set_of(lifted.state.round().seated())));
}

/// At a cadence of 2 the checks run in rounds 2, 4, 6, ... only.
#[test]
fn at_a_cadence_of_two_the_checks_run_in_the_even_rounds() {
    let mut chain = Gated::new(4, 3, 2, 2);
    let first = chain.world.register(0, "spareone");
    let second = chain.world.register(1, "sparetwo");
    chain.step(1, vec![first, second]);
    let votes = vec![
        chain.world.vote(0, "spareone"),
        chain.world.vote(1, "sparetwo"),
    ];
    chain.step(2, votes);
    chain.forge(3..48);
    assert!(!chain.records.is_empty());
    assert!(chain.records.iter().all(|(round, _, _)| round % 2 == 0));
    assert_eq!(chain.records[0].0, 2);
    chain.assert_one_seat();
}

/// A seated validator with the most votes resigns: it keeps its seat and the tier of its rank
/// until the change it causes takes effect, and it leaves before the lowest-ranked one. After its
/// revoke it is eligible again and is elected back in place of the lowest-ranked seated validator.
#[test]
fn a_resigned_seated_validator_leaves_first_and_returns_after_its_revoke() {
    let mut chain = Gated::new(4, 3, 1, 1);
    let top = chain.world.validators[3].address;
    let name = chain.world.name_of(&top);
    let first = chain.world.register(0, "spareone");
    let vote = chain.world.vote(0, &name);
    chain.step(1, vec![first, vote]);
    let resign = chain.world.resign(&top, ResignKind::Temporary);
    chain.step(2, vec![resign]);
    chain.step(3, Vec::new());
    chain.step(4, Vec::new());
    assert_eq!(
        chain.records.first().map(|r| (r.1, r.2)),
        Some((top, chain.world.spare[0].address)),
        "the resigned validator leaves first"
    );
    // Until the effect it keeps its seat, and its rank is the first by its votes.
    assert!(chain.world.state.round().seated().contains(&top));
    assert_eq!(chain.world.state.round().rank_of(&top), Some(1));
    let mut slot = 5;
    while chain.effects.is_empty() {
        chain.step(slot, Vec::new());
        slot += 1;
        assert!(slot < 64, "the change took effect");
    }
    assert!(!chain.world.state.round().seated().contains(&top));
    let revoke = chain.world.resign(&top, ResignKind::Revoke);
    chain.step(slot, vec![revoke]);
    chain.forge(slot + 1..slot + 40);
    assert_eq!(chain.effects.len(), 2, "{:?}", chain.effects);
    assert_eq!(chain.effects[1].1.entering, top);
    assert!(chain.world.state.round().seated().contains(&top));
    chain.assert_one_seat();
}

/// While finality stalls (two of four validators forge) a change stays pending and no check runs.
/// Once all forge again and the election block is final, a whole round is left without a block:
/// the effect is carried to the next opening block, and the slots of the empty round are assigned
/// by the parent round's set (the step's oracle checks the missed slots).
#[test]
fn a_stall_and_an_empty_round_carry_the_change_to_a_later_round_start() {
    let mut chain = Gated::new(4, 3, 2, 1);
    let first = chain.world.register(0, "spareone");
    chain.step(1, vec![first]);
    let vote = chain.world.vote(0, "spareone");
    chain.step(2, vec![vote]);
    chain.forge(3..5);
    let pending = pending_of(&chain.world.state).expect("a change recorded in round 2");
    let keep: Vec<Address> = chain
        .world
        .state
        .round()
        .seated()
        .iter()
        .filter(|a| **a != pending.leaving)
        .take(2)
        .copied()
        .collect();
    for slot in 5..40 {
        if keep.contains(&chain.world.producer_of(slot)) {
            chain.step(slot, Vec::new());
        }
        let finalized = chain.world.state.finalized_height().expect("a tally");
        assert!(
            finalized < pending.election_height,
            "two of four cannot finalize"
        );
        assert_eq!(pending_of(&chain.world.state), Some(pending));
    }
    assert!(chain.effects.is_empty());
    // Every validator forges until the election block is final and the change still waits for a
    // round start.
    let mut slot = 40;
    loop {
        chain.step(slot, Vec::new());
        slot += 1;
        let finalized = chain.world.state.finalized_height().expect("a tally");
        if finalized >= pending.election_height {
            break;
        }
        assert!(slot < 120, "finality resumes");
    }
    assert!(chain.effects.is_empty());
    // The next round has no block; the one after it opens with the effect.
    let round = chain.world.round_of_slot(slot - 1);
    let opener = (round + 1) * 4;
    let applied = chain.step(opener, Vec::new());
    assert_eq!(chain.world.round_of_slot(opener), round + 2);
    assert_eq!(applied.set_change.and_then(|o| o.effect), Some(pending));
    assert!(
        applied.missed.len() >= 4,
        "the empty round's slots are missed"
    );
    chain.forge(opener + 1..opener + 12);
    chain.assert_one_seat();
}

/// The entering validator's consensus key, updated while the change is pending, is the key of the
/// key table of the round in which it takes its seat.
#[test]
fn the_key_table_is_taken_after_the_effect_and_the_enactment() {
    let mut chain = Gated::new(4, 3, 1, 1);
    let first = chain.world.register(0, "spareone");
    chain.step(1, vec![first]);
    let vote = chain.world.vote(0, "spareone");
    chain.step(2, vec![vote]);
    chain.forge(3..5);
    let entering = pending_of(&chain.world.state).expect("a change").entering;
    let (update, fresh) = chain.world.key_update(&entering);
    chain.step(5, vec![update]);
    let mut slot = 6;
    let applied = loop {
        let applied = chain.step(slot, Vec::new());
        slot += 1;
        if applied
            .set_change
            .as_ref()
            .is_some_and(|o| o.effect.is_some())
        {
            break applied;
        }
        assert!(slot < 64, "the change took effect");
    };
    let keys = applied.round_keys.expect("a key table");
    let AnySecretKey::MlDsa65(seed) = &fresh;
    let fresh_id = seed.public_key().key_id();
    assert!(
        keys.seats()
            .iter()
            .any(|seat| seat.validator == entering && seat.consensus_key == fresh_id)
    );
}

/// Every revert of the chain restores the state before the block, the rules state included, from
/// the record held in memory and from the record read back from its stored bytes alike, for every
/// block of the enforced chain, one that opens a round or not (any block may change the rules
/// state: a key enacted, a validator registered, evidence recorded): the stored record holds the
/// rules part. The state replayed from the genesis block equals the state after every block.
#[test]
fn reverts_and_the_replay_restore_the_rules_state_exactly() {
    let mut chain = Gated::new(4, 3, 2, 1);
    let first = chain.world.register(0, "spareone");
    chain.step(1, vec![first]);
    let vote = chain.world.vote(0, "spareone");
    chain.step(2, vec![vote]);
    chain.forge(3..40);
    assert!(!chain.effects.is_empty());
    let world = &chain.world;
    // The replay.
    let mut replayed = world.genesis.clone();
    for (i, block) in world.blocks.iter().enumerate() {
        world.apply_to(&mut replayed, block).expect("replayed");
        assert_eq!(replayed, world.history[i + 1], "height {}", i + 2);
    }
    // The stored undo record of the tip's block, its rules part with it.
    let forms = StoreForms::of(&world.milestones).expect("the forms");
    let stored = |state: &State| {
        let (height, undo) = state.newest_undo().expect("a record");
        let bytes = encode_block_undo(undo).expect("encoded");
        (
            height,
            decode_block_undo(&bytes, height, &forms).expect("decoded"),
        )
    };
    let mut state = world.state.clone();
    for (index, before) in world.history.iter().enumerate().rev().skip(1) {
        let mut bare = state.clone_without_journal();
        let (height, undo) = stored(&state);
        bare.push_undo(height, undo).expect("put back");
        assert_eq!(
            bare.undo_at(height),
            state.undo_at(height),
            "height {height}"
        );
        bare.revert_last_block()
            .expect("a revert through the stored record");
        assert_eq!(&bare, before, "height {height}");
        state.revert_last_block().expect("reverted");
        assert_eq!(&state, before, "index {index}");
    }
    assert_eq!(state.height(), 1);
}
