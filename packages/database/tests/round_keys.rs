//! The key table of a round (`round_keys`): one row per seat, by position in the forging order,
//! written whole at the round's start, replaced whole, trimmed with the round record on a
//! rollback, cleared with the state, checked against the seated list by the integrity check, and
//! part of a store of schema version 2, which a file of version 1 does not satisfy. Synthetic
//! rows only: the store never reads inside a key id.

mod common;

use common::{Scratch, account_write, b32, fill};
use heartwood_database::{
    ChainRead, ChainWrite, Database, DatabaseError, RoundKeyRow, RoundRow, SCHEMA_VERSION,
};

fn invalid(result: Result<(), DatabaseError>) {
    assert!(
        matches!(result, Err(DatabaseError::InvalidRow { .. })),
        "{result:?}"
    );
}

fn rows(round: u32, keys: &[u8]) -> Vec<RoundKeyRow> {
    (0u32..)
        .zip(keys)
        .map(|(position, key)| RoundKeyRow {
            round,
            position,
            key_id: b32(*key),
        })
        .collect()
}

fn seated(round: u32) -> RoundRow {
    RoundRow {
        round,
        validators: vec![b32(9), b32(3), b32(7)],
    }
}

/// The store-format test of the schema: the version this build creates and reads is 4, the meta
/// table can name it and no other, and the schema holds the key table with the columns the rows
/// use (the whole list of tables is pinned by the connection's own test).
#[test]
fn the_store_format_names_schema_version_4_and_holds_the_key_table() {
    assert_eq!(SCHEMA_VERSION, 4);
    let scratch = Scratch::new("round-keys-format");
    let mut database = scratch.open();
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 4);
    let columns: Vec<(String, String, i64)> = raw
        .prepare("SELECT name, type, pk FROM pragma_table_info('round_keys') ORDER BY cid")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        columns,
        vec![
            ("round".to_owned(), "INTEGER".to_owned(), 1),
            ("position".to_owned(), "INTEGER".to_owned(), 2),
            ("key_id".to_owned(), "BLOB".to_owned(), 0),
        ]
    );
    // The meta table records the version the build writes.
    let mut chunk = database.begin().unwrap();
    chunk
        .put_meta(&heartwood_database::ChainMeta {
            schema_version: SCHEMA_VERSION,
            chain_id: 27_668,
            genesis_id: b32(0x44),
            state_format: 1,
        })
        .unwrap();
    chunk.commit().unwrap();
    let stored: String = raw
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "4");
    assert_eq!(database.meta().unwrap().unwrap().schema_version, 4);
}

/// A file of the earlier layout (version 1, no key table) is not opened by this build: the
/// finality release starts from a genesis block and does not upgrade a store.
#[test]
fn a_store_of_schema_version_1_is_refused() {
    let scratch = Scratch::new("round-keys-v1");
    drop(scratch.open());
    {
        let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
        raw.execute_batch("DROP TABLE round_keys").unwrap();
        raw.pragma_update(None, "user_version", 1).unwrap();
    }
    assert_eq!(
        Database::open(&scratch.settings()).unwrap_err(),
        DatabaseError::SchemaVersion {
            found: "1".to_owned(),
            expected: SCHEMA_VERSION
        }
    );
}

#[test]
fn a_key_table_is_written_whole_read_by_position_and_replaced_whole() {
    let scratch = Scratch::new("round-keys-rw");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_round(&seated(1)).unwrap();
    chunk.put_round(&seated(2)).unwrap();
    chunk.put_round_keys(&rows(2, &[0xA1, 0xA2, 0xA3])).unwrap();
    let mut write = account_write(3, 0x21, 1);
    write.round = Some((2, vec![2]));
    chunk.put_state(&write).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.round_keys(1).unwrap(), None);
    assert_eq!(
        database.round_keys(2).unwrap(),
        Some(rows(2, &[0xA1, 0xA2, 0xA3]))
    );
    // Rows of one round are written in any order and read back by position.
    let mut shuffled = rows(2, &[0xB1, 0xB2, 0xB3]);
    shuffled.reverse();
    let mut chunk = database.begin().unwrap();
    chunk.put_round_keys(&shuffled).unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        database.round_keys(2).unwrap(),
        Some(rows(2, &[0xB1, 0xB2, 0xB3]))
    );
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn rows_that_do_not_make_a_table_are_refused() {
    let scratch = Scratch::new("round-keys-invalid");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let mut chunk = database.begin().unwrap();
    // No seat.
    invalid(chunk.put_round_keys(&[]));
    // Rows of two rounds.
    let mut two_rounds = rows(1, &[1, 2]);
    two_rounds[1].round = 2;
    invalid(chunk.put_round_keys(&two_rounds));
    // A position twice, a position missing.
    let mut twice = rows(1, &[1, 2]);
    twice[1].position = 0;
    invalid(chunk.put_round_keys(&twice));
    let mut gap = rows(1, &[1, 2]);
    gap[1].position = 2;
    invalid(chunk.put_round_keys(&gap));
    // A key seated twice.
    invalid(chunk.put_round_keys(&rows(1, &[5, 5])));
}

#[test]
fn a_rollback_takes_the_key_tables_of_later_rounds_with_the_round_record() {
    let scratch = Scratch::new("round-keys-rollback");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    for round in 1..=2 {
        chunk.put_round(&seated(round)).unwrap();
        chunk
            .put_round_keys(&rows(
                round,
                &[0x10 + u8::try_from(round).unwrap(), 0x20, 0x30],
            ))
            .unwrap();
    }
    let mut write = account_write(3, 0x21, 1);
    write.round = Some((2, vec![2]));
    chunk.put_state(&write).unwrap();
    chunk.commit().unwrap();
    assert!(database.round_keys(2).unwrap().is_some());
    assert!(database.integrity().unwrap().is_ok());
    let mut chunk = database.begin().unwrap();
    let mut back = account_write(3, 0x21, 1);
    back.round = Some((1, vec![1]));
    chunk.put_state(&back).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.round_keys(2).unwrap(), None);
    assert!(database.round_keys(1).unwrap().is_some());
    assert!(database.integrity().unwrap().is_ok());
    // `state clear` empties the key tables with the rest of the state.
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.round_keys(1).unwrap(), None);
}

/// `reset` empties the key tables with every other table, and a key table with no round record is
/// a problem the integrity check names.
#[test]
fn a_reset_clears_the_key_tables_and_orphans_are_found() {
    let scratch = Scratch::new("round-keys-reset");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_round(&seated(1)).unwrap();
    chunk.put_round_keys(&rows(1, &[1, 2, 3])).unwrap();
    chunk.put_state(&account_write(3, 0x21, 1)).unwrap();
    chunk.commit().unwrap();
    assert!(database.integrity().unwrap().is_ok());
    // The state tables are deleted but the key table is put back: an orphan.
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.put_round_keys(&rows(1, &[1, 2, 3])).unwrap();
    chunk.commit().unwrap();
    let report = database.integrity().unwrap();
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("key tables without a round record")),
        "{report:?}"
    );
    database.reset().unwrap();
    assert_eq!(database.round_keys(1).unwrap(), None);
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    let rows_left: i64 = raw
        .query_row("SELECT COUNT(*) FROM round_keys", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows_left, 0);
}

#[test]
fn the_integrity_check_compares_a_key_table_with_the_seated_list_of_its_round() {
    let scratch = Scratch::new("round-keys-integrity");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_round(&seated(1)).unwrap();
    chunk.put_state(&account_write(3, 0x21, 1)).unwrap();
    // A table of two seats for a round of three.
    chunk.put_round_keys(&rows(1, &[1, 2])).unwrap();
    chunk.commit().unwrap();
    let report = database.integrity().unwrap();
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("another number of seats")),
        "{report:?}"
    );
    let mut chunk = database.begin().unwrap();
    chunk.put_round_keys(&rows(1, &[1, 2, 3])).unwrap();
    chunk.commit().unwrap();
    assert!(database.integrity().unwrap().is_ok());
}
