//! The node-local table of the set changes that took effect (`finality_changes`, schema 3): a row is
//! written with the block whose round start applied the change, read back ascending by the round of
//! the effect, removed when a later round record names an earlier round (a revert or a rollback),
//! and cleared with the tables the blocks determine, so that a replay from the genesis block writes
//! it again; the start's integrity check names a row of a round the store has not reached and a row
//! whose seats the stored list of its round does not hold. Synthetic rows: the store never judges a
//! row's content beyond its shape.

mod common;

use common::{Scratch, b32, block_id, fill};
use heartwood_database::{
    ChainRead, ChainRow, ChainWrite, DatabaseError, FinalityChangeRow, RoundRow, StateWrite,
};

fn row(effect_round: u32, sequence: u32) -> FinalityChangeRow {
    FinalityChangeRow {
        effect_round,
        election_height: effect_round * 4 - 3,
        leaving: b32(0x10 + effect_round as u8),
        entering: b32(0x40 + effect_round as u8),
        entrant_key_id: b32(0x70 + effect_round as u8),
        sequence,
    }
}

/// The round record of round `round`, with the supply and chain records of the stored tip (the store
/// does not read their bytes).
fn round_to(chunk: &mut (impl ChainWrite + ChainRead), round: u32) {
    let height = chunk.tip_height().unwrap().unwrap();
    chunk
        .put_state(&StateWrite {
            supply: Some(vec![1]),
            round: Some((round, vec![round as u8])),
            chain: Some(ChainRow {
                height,
                block_id: block_id(height),
                record: vec![2],
            }),
            ..StateWrite::default()
        })
        .unwrap();
}

/// The seated list of `round`: the entrant of `change` seated in place of the leaving account.
fn seated(chunk: &mut impl ChainWrite, round: u32, change: &FinalityChangeRow) {
    chunk
        .put_round(&RoundRow {
            round,
            validators: vec![b32(1), change.entering, b32(2)],
        })
        .unwrap();
}

#[test]
fn a_change_is_stored_with_its_round_and_goes_with_a_revert_of_the_round() {
    let scratch = Scratch::new("finality-changes");
    let mut database = scratch.open();
    fill(&mut database, 9);
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 3);
    let above = chunk.put_finality_change(&row(4, 1));
    assert!(
        matches!(above, Err(DatabaseError::InvalidRow { .. })),
        "{above:?}"
    );
    chunk.put_finality_change(&row(3, 1)).unwrap();
    seated(&mut chunk, 3, &row(3, 1));
    round_to(&mut chunk, 5);
    chunk.put_finality_change(&row(5, 2)).unwrap();
    seated(&mut chunk, 5, &row(5, 2));
    chunk.commit().unwrap();
    assert_eq!(
        database.finality_changes().unwrap(),
        vec![row(3, 1), row(5, 2)]
    );
    assert!(database.integrity().unwrap().is_ok());
    // A block of the same round written again keeps the row; a round record of round 4 (the
    // revert of the block that opened round 5) removes the row of round 5 and nothing else.
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 5);
    chunk.commit().unwrap();
    assert_eq!(database.finality_changes().unwrap().len(), 2);
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 4);
    chunk.commit().unwrap();
    assert_eq!(database.finality_changes().unwrap(), vec![row(3, 1)]);
    // A rollback writes the round record of the state it went back to.
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(2).unwrap();
    round_to(&mut chunk, 1);
    chunk.commit().unwrap();
    assert!(database.finality_changes().unwrap().is_empty());
}

#[test]
fn state_clear_and_reset_take_every_change() {
    let scratch = Scratch::new("finality-changes-clear");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 6);
    chunk.put_finality_change(&row(2, 1)).unwrap();
    chunk.put_finality_change(&row(6, 2)).unwrap();
    chunk.commit().unwrap();
    // A state clear keeps the blocks; the replay from the genesis block writes the rows again.
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert!(database.finality_changes().unwrap().is_empty());
    assert_eq!(database.tip_height().unwrap(), Some(4));
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 6);
    chunk.put_finality_change(&row(6, 2)).unwrap();
    chunk.commit().unwrap();
    database.reset().unwrap();
    assert!(database.finality_changes().unwrap().is_empty());
}

#[test]
fn the_integrity_check_names_a_change_the_stored_rounds_do_not_hold() {
    let scratch = Scratch::new("finality-changes-check");
    let mut database = scratch.open();
    fill(&mut database, 6);
    let mut chunk = database.begin().unwrap();
    round_to(&mut chunk, 4);
    chunk.put_finality_change(&row(4, 1)).unwrap();
    // The stored list of round 4 seats the account the row says left.
    chunk
        .put_round(&RoundRow {
            round: 4,
            validators: vec![row(4, 1).leaving, row(4, 1).entering],
        })
        .unwrap();
    chunk.commit().unwrap();
    let report = database.integrity().unwrap();
    assert!(
        (report.problems.iter()).any(|p| p.contains("set changes whose seats")),
        "{:?}",
        report.problems
    );
    // The same row with the list that seats the entrant and not the leaving account.
    let mut chunk = database.begin().unwrap();
    seated(&mut chunk, 4, &row(4, 1));
    chunk.commit().unwrap();
    assert!(database.integrity().unwrap().is_ok());
}
