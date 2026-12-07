//! The decided recovery records (`recovery_decisions`, schema 3): a row is written with the block
//! that decided it, read back ascending by round, deleted with that block by a rollback, and
//! cleared with the tables the blocks determine; the start's integrity check names a row above the
//! tip and rows out of round order. Synthetic rows: the store never reads a record's content.

mod common;

use common::{Scratch, b32, fill};
use heartwood_database::{ChainRead, ChainWrite, DatabaseError, RecoveryRow, SCHEMA_VERSION};

fn row(round: u32, set_id: u32, applied: bool, height: u32) -> RecoveryRow {
    RecoveryRow {
        round,
        set_id,
        record_hash: b32(round as u8),
        applied,
        height,
    }
}

#[test]
fn a_decision_is_stored_with_its_block_and_goes_with_it() {
    let scratch = Scratch::new("recovery-rows");
    let mut database = scratch.open();
    assert_eq!(SCHEMA_VERSION, 4);
    fill(&mut database, 8);
    let mut chunk = database.begin().unwrap();
    let above = chunk.put_recovery_decision(&row(9, 4, true, 9));
    assert!(
        matches!(above, Err(DatabaseError::InvalidRow { .. })),
        "{above:?}"
    );
    // Two records decided at one block (an empty round before it), then a later one.
    chunk.put_recovery_decision(&row(3, 1, false, 5)).unwrap();
    chunk.put_recovery_decision(&row(4, 2, true, 5)).unwrap();
    chunk.put_recovery_decision(&row(6, 3, true, 7)).unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        database.recovery_decisions().unwrap(),
        vec![row(3, 1, false, 5), row(4, 2, true, 5), row(6, 3, true, 7)]
    );
    assert!(database.integrity().unwrap().is_ok());
    // A rollback below the block of round 6 takes its row; the block at 5 keeps both of its own.
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(6).unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        database.recovery_decisions().unwrap(),
        vec![row(3, 1, false, 5), row(4, 2, true, 5)]
    );
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(4).unwrap();
    chunk.commit().unwrap();
    assert!(database.recovery_decisions().unwrap().is_empty());
}

#[test]
fn state_clear_keeps_the_decisions_at_or_below_the_tip_and_reset_takes_them() {
    let scratch = Scratch::new("recovery-clear");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    chunk.put_recovery_decision(&row(2, 1, true, 3)).unwrap();
    chunk.put_recovery_decision(&row(3, 2, false, 4)).unwrap();
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    // The rows of the blocks the store keeps stay, the one of the tip included.
    assert_eq!(
        database.recovery_decisions().unwrap(),
        vec![row(2, 1, true, 3), row(3, 2, false, 4)]
    );
    assert_eq!(database.tip_height().unwrap(), Some(4));
    assert!(database.integrity().unwrap().is_ok());
    database.reset().unwrap();
    assert!(database.recovery_decisions().unwrap().is_empty());
}

#[test]
fn the_integrity_check_names_decisions_out_of_round_order() {
    let scratch = Scratch::new("recovery-order");
    let mut database = scratch.open();
    fill(&mut database, 6);
    let mut chunk = database.begin().unwrap();
    // The later round decided at the lower height: no chain decides records so.
    chunk.put_recovery_decision(&row(3, 1, true, 6)).unwrap();
    chunk.put_recovery_decision(&row(5, 2, true, 4)).unwrap();
    chunk.commit().unwrap();
    let report = database.integrity().unwrap();
    assert!(!report.is_ok());
    assert!(
        (report.problems.iter()).any(|p| p.contains("recovery decisions out of round order")),
        "{:?}",
        report.problems
    );
}
