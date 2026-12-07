//! The history database's writer, over plain records: one commit per block, revert, restart,
//! the pin and the status.

mod common;

use common::{ROOT, Scratch, address, genesis, next};
use heartwood_indexer::{ChainPin, Index, IndexError, IndexState};

fn pin() -> ChainPin {
    ChainPin {
        chain_id: 27_668,
        genesis_hash: common::id(1, 0),
        ceremony_id: [0x33; 32],
    }
}

fn ok(_: &[heartwood_indexer::Balance]) -> Result<(), String> {
    Ok(())
}

#[test]
fn a_block_is_saved_with_everything_derived_from_it_and_a_restart_finds_it() {
    let scratch = Scratch::new("save");
    let first = genesis();
    let second = next(&first, 1);
    {
        let mut index = Index::open(&scratch.file()).unwrap();
        index.pin(&pin()).unwrap();
        index.apply(&first, ok).unwrap();
        index.apply(&second, ok).unwrap();
        let tip = index.tip().unwrap().unwrap();
        assert_eq!((tip.height, tip.id), (2, second.id));
        // The balances after each block: the sender paid 105 (the fee and the amount).
        assert_eq!(index.balance_at(&address(1), &ROOT, 1).unwrap(), 1_000);
        assert_eq!(index.balance_at(&address(1), &ROOT, 2).unwrap(), 895);
        assert_eq!(index.balance_at(&address(2), &ROOT, 1).unwrap(), 0);
        assert_eq!(index.balance_at(&address(2), &ROOT, 2).unwrap(), 100);
        assert_eq!(index.balance_at(&address(7), &ROOT, 2).unwrap(), 90);
        assert_eq!(index.balance_at(&address(9), &ROOT, 2).unwrap(), 10);
        // Rows: operations of the transfer (3) and the block-level ones (2), the received table
        // (a transfer, a donation, a reward).
        assert_eq!(index.count("operations").unwrap(), 1 + 3 + 2);
        assert_eq!(index.count("received").unwrap(), 1 + 3);
        assert_eq!(index.count("transactions").unwrap(), 2);
        // Events: the genesis block with its transaction, then a block with its transaction.
        assert_eq!(index.count("block_events").unwrap(), 2);
        assert_eq!(index.count("stream_events").unwrap(), 4);
    }
    // The same file again: the same state.
    let mut index = Index::open(&scratch.file()).unwrap();
    index.pin(&pin()).unwrap();
    let tip = index.tip().unwrap().unwrap();
    assert_eq!((tip.height, tip.id), (2, second.id));
    assert_eq!(index.balance_at(&address(2), &ROOT, 2).unwrap(), 100);
    assert_eq!(index.id_at(1).unwrap(), Some(first.id));
}

#[test]
fn taking_blocks_back_removes_every_derived_row_and_logs_the_inverse_events_newest_first() {
    let scratch = Scratch::new("revert");
    let first = genesis();
    let second = next(&first, 1);
    let third = next(&second, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    for block in [&first, &second, &third] {
        index.apply(block, ok).unwrap();
    }
    assert_eq!(index.revert_to(1).unwrap(), 2);
    let tip = index.tip().unwrap().unwrap();
    assert_eq!(tip.height, 1);
    for table in [
        "operations",
        "received",
        "balances",
        "transactions",
        "blocks",
    ] {
        let rows = index.count(table).unwrap();
        assert!(
            rows <= 1,
            "{table} keeps only the genesis block's rows: {rows}"
        );
    }
    assert_eq!(index.balance_at(&address(2), &ROOT, 3).unwrap(), 0);
    // The logs only grow: 3 added, then the removals newest first, with the blocks' transactions.
    let kinds: Vec<(String, u32)> = index
        .connection()
        .prepare("SELECT kind, height FROM block_events ORDER BY sequence")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected = [
        ("block_added", 1),
        ("block_added", 2),
        ("block_added", 3),
        ("block_removed", 3),
        ("block_removed", 2),
    ];
    assert_eq!(
        kinds,
        expected.map(|(kind, height)| (kind.to_owned(), height))
    );
    let names: Vec<String> = index
        .connection()
        .prepare("SELECT name FROM stream_events WHERE id > 6 ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        names,
        [
            "transaction.reverted",
            "block.reverted",
            "transaction.reverted",
            "block.reverted"
        ]
    );
    // The replacing block of another branch is applied after the revert.
    let other = next(&first, 2);
    index.apply(&other, ok).unwrap();
    assert_eq!(index.id_at(2).unwrap(), Some(other.id));
}

#[test]
fn a_block_that_does_not_follow_the_tip_is_refused() {
    let scratch = Scratch::new("follow");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    assert!(matches!(
        index.apply(&second, ok),
        Err(IndexError::NotNext { height: 2, tip: 0 })
    ));
    index.apply(&first, ok).unwrap();
    let mut elsewhere = second.clone();
    elsewhere.previous = [9; 32];
    assert!(matches!(
        index.apply(&elsewhere, ok),
        Err(IndexError::NotChained { .. })
    ));
    index.apply(&second, ok).unwrap();
    assert!(matches!(
        index.apply(&second, ok),
        Err(IndexError::NotNext { height: 2, tip: 2 })
    ));
}

#[test]
fn a_block_whose_balances_the_check_refuses_leaves_nothing_behind() {
    let scratch = Scratch::new("verify");
    let first = genesis();
    let mut index = Index::open(&scratch.file()).unwrap();
    let refused = index.apply(&first, |_| {
        Err("a balance the state does not hold".to_owned())
    });
    assert!(matches!(
        refused,
        Err(IndexError::Reconciliation { height: 1, .. })
    ));
    assert_eq!(index.tip().unwrap(), None);
    for table in [
        "blocks",
        "transactions",
        "operations",
        "received",
        "balances",
        "stream_events",
    ] {
        assert_eq!(index.count(table).unwrap(), 0, "{table}");
    }
    index.apply(&first, ok).unwrap();
}

#[test]
fn an_account_cannot_be_debited_below_zero() {
    let scratch = Scratch::new("negative");
    let first = genesis();
    let mut spend = next(&first, 1);
    // The transfer moves more than account 1 holds.
    spend.transactions = vec![common::transfer(2, 0, 1, 2, 5_000, 5)];
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&first, ok).unwrap();
    assert!(matches!(
        index.apply(&spend, ok),
        Err(IndexError::Reconciliation { height: 2, .. })
    ));
    assert_eq!(index.tip().unwrap().unwrap().height, 1);
}

#[test]
fn an_index_is_bound_to_its_chain_and_another_chain_is_refused_and_reported() {
    let scratch = Scratch::new("pin");
    let mut index = Index::open(&scratch.file()).unwrap();
    assert_eq!(index.pinned().unwrap(), None);
    index.pin(&pin()).unwrap();
    index.pin(&pin()).unwrap();
    assert_eq!(index.pinned().unwrap(), Some(pin()));
    let other = ChainPin {
        genesis_hash: [0xee; 32],
        ..pin()
    };
    assert!(matches!(
        index.pin(&other),
        Err(IndexError::ChainMismatch { .. })
    ));
    assert_eq!(index.status().unwrap().state, IndexState::ChainMismatch);
}

#[test]
fn the_status_follows_the_relay_and_a_halt_stays() {
    let scratch = Scratch::new("status");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    assert_eq!(index.status().unwrap().state, IndexState::CatchingUp);
    index.apply(&first, ok).unwrap();
    index.apply(&second, ok).unwrap();
    index.set_relay(5, true).unwrap();
    assert_eq!(index.status().unwrap().state, IndexState::CatchingUp);
    index.set_relay(2, true).unwrap();
    let status = index.status().unwrap();
    assert_eq!(status.state, IndexState::Following);
    assert_eq!(status.relay.unwrap().tip_index, 2);
    assert_eq!(status.events, Some((1, 4)));
    index.halt("bad_reward", 3, &[7; 32]).unwrap();
    // The first reason stays.
    index.halt("later", 4, &[8; 32]).unwrap();
    let status = index.status().unwrap();
    assert_eq!(status.state, IndexState::Halted);
    let halt = status.halt.unwrap();
    assert_eq!((halt.code.as_str(), halt.height), ("bad_reward", 3));
}

#[test]
fn a_file_of_another_program_is_not_taken_for_an_index() {
    let scratch = Scratch::new("foreign");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let foreign = rusqlite::Connection::open(scratch.file()).unwrap();
    foreign
        .execute_batch("CREATE TABLE notes (text TEXT);")
        .unwrap();
    drop(foreign);
    assert!(matches!(
        Index::open(&scratch.file()),
        Err(IndexError::SchemaVersion { .. })
    ));
    // Nothing of the file was changed on the way to the refusal: it keeps its journal mode.
    let foreign = rusqlite::Connection::open(scratch.file()).unwrap();
    let mode: String = foreign
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    assert!(!scratch.0.join("index.sqlite-wal").exists());
}

#[test]
fn a_block_over_another_at_its_height_replaces_it_in_one_commit_or_leaves_the_old_chain_whole() {
    let scratch = Scratch::new("over");
    let first = genesis();
    let old = next(&first, 1);
    let old_next = next(&old, 1);
    let new = next(&first, 2);
    let mut index = Index::open(&scratch.file()).unwrap();
    for block in [&first, &old, &old_next] {
        index.apply(block, ok).unwrap();
    }
    // The same block again changes nothing, and writes no event.
    index.apply_over(&old, ok).unwrap();
    assert_eq!(index.count("block_events").unwrap(), 3);
    // A replacement that the check refuses leaves the old chain as it was.
    let refused = index.apply_over(&new, |_| Err("no".to_owned()));
    assert!(matches!(refused, Err(IndexError::Reconciliation { .. })));
    assert_eq!(index.tip().unwrap().unwrap().height, 3);
    assert_eq!(index.id_at(2).unwrap(), Some(old.id));
    assert_eq!(index.count("block_events").unwrap(), 3);
    // One that is accepted takes the old blocks back and puts itself in their place.
    index.apply_over(&new, ok).unwrap();
    assert_eq!(index.tip().unwrap().unwrap().height, 2);
    assert_eq!(index.id_at(2).unwrap(), Some(new.id));
    // Logged: three added, two removed (newest first), one added.
    let kinds: Vec<String> = index
        .connection()
        .prepare("SELECT kind || ' ' || height FROM block_events ORDER BY sequence")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        kinds,
        [
            "block_added 1",
            "block_added 2",
            "block_added 3",
            "block_removed 3",
            "block_removed 2",
            "block_added 2"
        ]
    );
    assert!(index.count("nothing").is_err());
}

#[test]
fn only_the_state_rules_refusals_stop_the_indexer_and_not_a_block_that_does_not_fit_the_chain() {
    use heartwood_indexer::follower::halts_on;
    for code in [
        "bad_reward",
        "bad_economics",
        "wrong_producer",
        "bad_slot",
        "bad_signature",
    ] {
        assert!(halts_on(Some(code)), "{code}");
    }
    assert!(halts_on(None));
    for code in ["bad_height", "bad_previous"] {
        assert!(!halts_on(Some(code)), "{code}");
    }
}

/// A block of `trips` round trips: account 1 sends `amount` to account 2 and account 2 sends it
/// back, each as its own transfer, with no fee.
fn round_trips(
    parent: &heartwood_indexer::BlockRecord,
    amount: u128,
    trips: u8,
) -> heartwood_indexer::BlockRecord {
    use heartwood_indexer::effects::Credit;
    let mut block = next(parent, 1);
    block.transactions.clear();
    block.block_operations.clear();
    block.credits.clear();
    block.total_fee = 0;
    block.reward = 0;
    block.burned_fees = 0;
    block.forger_payout = 0;
    for step in 0..trips * 2 {
        let (from, to) = if step % 2 == 0 { (1, 2) } else { (2, 1) };
        let record = common::transfer(block.height, step, from, to, amount, 0);
        block.credits.push(Credit {
            index: u32::from(step),
            kind: "transfer",
            address: address(to),
            sender: Some(address(from)),
            asset: ROOT,
            amount,
        });
        block.transactions.push(record);
    }
    block
}

/// A genesis block that gives account 1 the whole of the largest possible balance.
fn full_genesis() -> heartwood_indexer::BlockRecord {
    let mut first = genesis();
    first.transactions[0].operations[0] = common::credit_op("GENESIS_ISSUE", 1, u128::MAX);
    first.credits[0].amount = u128::MAX;
    first
}

#[test]
fn a_valid_block_that_sends_the_top_balance_out_and_back_is_saved_with_the_same_balances() {
    // J7-07: the balance before plus the block's gross credits passes 2^128 - 1 although the
    // state, which applies the operations one by one, never does.
    let scratch = Scratch::new("round-trip");
    let first = full_genesis();
    let second = round_trips(&first, 1, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.pin(&pin()).unwrap();
    index.apply(&first, ok).unwrap();
    index.apply(&second, ok).unwrap();
    assert_eq!(index.balance_at(&address(1), &ROOT, 2).unwrap(), u128::MAX);
    assert_eq!(index.balance_at(&address(2), &ROOT, 2).unwrap(), 0);
}

#[test]
fn gross_sums_of_one_block_over_the_top_do_not_stop_the_index() {
    // The credits of account 1 alone add up to 2 * (2^128 - 1) in this block.
    let scratch = Scratch::new("round-trip-gross");
    let first = full_genesis();
    let second = round_trips(&first, u128::MAX, 2);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.pin(&pin()).unwrap();
    index.apply(&first, ok).unwrap();
    index.apply(&second, ok).unwrap();
    assert_eq!(index.balance_at(&address(1), &ROOT, 2).unwrap(), u128::MAX);
    assert_eq!(index.balance_at(&address(2), &ROOT, 2).unwrap(), 0);
}

#[test]
fn a_block_whose_net_change_leaves_the_range_is_still_refused() {
    let scratch = Scratch::new("round-trip-refused");
    let first = genesis();
    let mut second = round_trips(&first, 1, 1);
    // Drop the return leg: account 2 ends with 1 and account 1 with 999, which is fine, so
    // instead overdraw: account 2 sends back more than it holds.
    second.transactions[1] = common::transfer(2, 1, 2, 1, 5, 0);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.pin(&pin()).unwrap();
    index.apply(&first, ok).unwrap();
    assert!(matches!(
        index.apply(&second, ok),
        Err(IndexError::Reconciliation { .. })
    ));
}

/// The block after genesis, which holds a transfer of 100 from account 1 to account 2, saves a
/// round whose snapshot was taken on the state at `snapshot_height`; account 1 is its validator
/// and account 2 its voter. The number of voters funded by the validator that the row records.
fn funded_voters_of_a_round_opened_at_height_2(snapshot_height: u32, name: &str) -> i64 {
    use heartwood_indexer::effects::{RoundRow, WeightRow};
    let scratch = Scratch::new(name);
    let first = genesis();
    let mut second = next(&first, 1);
    second.rounds = vec![RoundRow {
        round: 2,
        validator: address(1),
        rank: 1,
        seated: true,
        vote_weight: 100,
        voters: 1,
        consensus_key: None,
        snapshot_height,
    }];
    second.weights = vec![WeightRow {
        validator: address(1),
        voter: address(2),
        weight: 100,
    }];
    let mut index = Index::open(&scratch.file()).unwrap();
    index.pin(&pin()).unwrap();
    index.apply(&first, ok).unwrap();
    index.apply(&second, ok).unwrap();
    let file = rusqlite::Connection::open(scratch.file()).unwrap();
    file.query_row(
        "SELECT funded_voters FROM round_snapshots WHERE height = 2",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn the_funding_of_a_snapshot_counts_only_transfers_up_to_the_height_of_its_state() {
    // J7-11: under rounds by slot the snapshot is the state before the block that opens the round
    // (height 1 here), so the transfer in that block (height 2) does not fund the voter yet.
    assert_eq!(
        funded_voters_of_a_round_opened_at_height_2(1, "funding-before"),
        0
    );
    // A snapshot taken on the state after the block counts it.
    assert_eq!(
        funded_voters_of_a_round_opened_at_height_2(2, "funding-after"),
        1
    );
}
