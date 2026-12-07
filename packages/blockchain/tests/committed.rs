//! The committed view: the validator set is shared between views that did not change it, the
//! round the next block opens is planned once per commit, the orders are forging orders, and the
//! newest blocks are bounded and follow a revert.

mod common;

use std::sync::Arc;

use common::{Limits, Net};
use heartwood_blockchain::Committed;
use heartwood_blockchain::committed::LAST_BLOCKS;
use heartwood_state::round_state::{plan_round, round_of, starts_round};

fn seats_at(net: &Net, height: u32) -> u8 {
    net.params(height)
        .active_validators
        .expect("activeValidators")
}

#[test]
fn a_commit_that_changed_no_validator_shares_the_set_and_one_that_did_copies_it() {
    let net = Net::new(3, 4, Limits::default());
    let state = net.genesis_state();
    let first = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    let same = first
        .advance(&state, &net.milestones, Vec::new(), false)
        .expect("a view");
    assert!(Arc::ptr_eq(&first.validators, &same.validators));
    assert_eq!(same.revision, first.revision + 1);
    assert_eq!(same.tip, *state.tip());
    let copied = same
        .advance(&state, &net.milestones, Vec::new(), true)
        .expect("a view");
    assert!(!Arc::ptr_eq(&same.validators, &copied.validators));
    assert_eq!(*same.validators, *copied.validators);
    // The earlier view is not disturbed by the later ones.
    assert_eq!(first.revision, 0);
}

#[test]
fn the_next_round_is_planned_exactly_when_the_next_block_opens_one() {
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    for _ in 0..8 {
        net.grow(&mut state, 1);
        let committed = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
        let next = state.height() + 1;
        let seats = seats_at(&net, next);
        let opens = starts_round(next, seats).expect("a round rule");
        assert_eq!(committed.next_round.is_some(), opens, "height {next}");
        if let Some(planned) = &committed.next_round {
            let number = round_of(next, seats).expect("a round number");
            assert_eq!(planned.number(), number);
            let again = plan_round(state.ledger(), number, net.params(next)).expect("a plan");
            assert_eq!(planned.order(), again.order());
            // The state starts a round when the last block of the one before it is applied, so
            // the round planned for the next block is the round the state is in already.
            assert_eq!(planned.number(), state.round().number(), "height {next}");
            assert_eq!(planned.order(), state.round().order(), "height {next}");
            assert_eq!(committed.round_of_next_block().number(), number);
        } else {
            assert_eq!(
                committed.round_of_next_block().number(),
                state.round().number()
            );
        }
        // Whichever round the next block is in, the view answers its order.
        let number = committed.round_of_next_block().number();
        assert!(committed.round_order(number).is_some());
    }
}

#[test]
fn the_order_of_a_round_of_53_seats_is_the_forging_order_of_its_slots() {
    let net = Net::new(53, 2, Limits::default());
    let mut state = net.genesis_state();
    net.grow(&mut state, 2);
    let committed = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    let round = state.round();
    let order = committed.round_order(round.number()).expect("the round");
    assert_eq!(order.len(), 53);
    for slot in 0..200_u64 {
        let index = usize::try_from(slot % 53).expect("an index");
        assert_eq!(
            Some(&order[index]),
            round.scheduled(slot).map(|address| address.as_bytes()),
            "slot {slot}"
        );
    }
    assert!(committed.round_order(round.number() + 1_000).is_none());
}

#[test]
fn the_newest_blocks_are_bounded_tip_last_and_a_revert_drops_those_above_the_tip() {
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    let mut committed = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    for n in 0..(LAST_BLOCKS + 5) {
        let to = net.others[(n + 1) % net.others.len()].address;
        let transaction = net.transfer(&state, n % net.others.len(), to, 1_000);
        let bytes = net.forge(&state, &[transaction], &common::Knobs::default());
        let processed = net
            .process(&mut state, bytes, common::LATE)
            .expect("a valid block");
        committed = committed
            .advance(
                &state,
                &net.milestones,
                vec![Arc::new(processed.block)],
                false,
            )
            .expect("a view");
    }
    assert_eq!(committed.last_blocks.len(), LAST_BLOCKS);
    assert_eq!(
        committed.last_blocks.last().map(|b| b.block.height),
        Some(state.height())
    );
    let heights: Vec<u32> = committed
        .last_blocks
        .iter()
        .map(|b| b.block.height)
        .collect();
    assert!(
        heights.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "consecutive, oldest first"
    );

    state.revert_last_block().expect("a revert");
    state.revert_last_block().expect("a revert");
    let after = committed
        .advance(&state, &net.milestones, Vec::new(), true)
        .expect("a view");
    assert_eq!(
        after.last_blocks.last().map(|b| b.block.height),
        Some(state.height())
    );
    assert_eq!(after.last_blocks.len(), LAST_BLOCKS - 2);
    assert_eq!(after.tip, *state.tip());
}

#[test]
fn the_ranking_table_is_the_one_taken_at_the_start_of_the_round_and_a_revert_brings_back_the_earlier()
 {
    use heartwood_state::dpos::{RankTable, rank_table};
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    let mut committed = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    // At the genesis block the state is in round 1 and the view holds a table for it: every
    // validator is ranked from 1, the seated ones first.
    let first = Arc::clone(committed.ranking().expect("a table at the start"));
    assert_eq!(first.round, state.round().number());
    let ranks: Vec<u32> = first.rows.iter().map(|row| row.rank).collect();
    assert_eq!(
        ranks,
        (1..=u32::try_from(ranks.len()).unwrap()).collect::<Vec<_>>()
    );
    let seats = usize::from(seats_at(&net, 1));
    assert_eq!(
        first.rows.iter().filter(|row| row.seated).count(),
        seats.min(ranks.len())
    );

    // Blocks one at a time, as the node thread applies them: at a block that starts a round the
    // table is taken from the state right then and handed to the view.
    let mut tables_by_round: Vec<(u32, Arc<RankTable>)> = vec![(first.round, first)];
    let mut previous_round = state.round().number();
    for n in 0..8 {
        let to = net.others[(n + 1) % net.others.len()].address;
        let transaction = net.transfer(&state, n % net.others.len(), to, 1_000);
        let bytes = net.forge(&state, &[transaction], &common::Knobs::default());
        let processed = net
            .process(&mut state, bytes, common::LATE)
            .expect("a valid block");
        let taken: Vec<RankTable> = processed
            .applied
            .round_started
            .iter()
            .map(|started| {
                rank_table(state.ledger(), started.number(), net.params(state.height()))
                    .expect("a table")
            })
            .collect();
        let round = state.round().number();
        committed = committed
            .advance_with(
                &state,
                &net.milestones,
                vec![Arc::new(processed.block)],
                false,
                taken,
            )
            .expect("a view");
        let held = committed.ranking().expect("a table for the state's round");
        assert_eq!(held.round, round);
        if round == previous_round {
            // Inside a round the table is the snapshot's, not made again.
            let same = &tables_by_round.last().expect("a table").1;
            assert!(Arc::ptr_eq(held, same), "height {}", state.height());
        } else {
            tables_by_round.push((round, Arc::clone(held)));
        }
        previous_round = round;
    }
    assert!(tables_by_round.len() >= 2, "the blocks crossed a round");

    // Reverting back into the earlier round brings its table back, the same one.
    while state.round().number() != tables_by_round[0].0 {
        state.revert_last_block().expect("a revert");
    }
    let after = committed
        .advance(&state, &net.milestones, Vec::new(), true)
        .expect("a view");
    let back = after.ranking().expect("the earlier round's table");
    assert!(Arc::ptr_eq(back, &tables_by_round[0].1));
    assert!(
        after
            .rankings
            .iter()
            .all(|(number, _)| *number <= tables_by_round[0].0)
    );
}
