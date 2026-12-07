//! Restart: a store closed and opened again holds what its committed chunks wrote, refuses another
//! chain or schema, and its integrity check names what is wrong when a stored table contradicts
//! another. The tables are changed with plain SQL on synthetic rows only.

mod common;

use common::{Scratch, account_write, b32, block, block_id, fill, heights};
use heartwood_database::{
    ChainMeta, ChainRead, ChainWrite, Database, DatabaseError, Reader, RoundRow, SCHEMA_VERSION,
    Settings,
};

fn meta(chain: u64) -> ChainMeta {
    ChainMeta {
        schema_version: SCHEMA_VERSION,
        chain_id: chain,
        genesis_id: block_id(1),
        state_format: 1,
    }
}

#[test]
fn everything_committed_is_there_after_a_restart() {
    let scratch = Scratch::new("restart-all");
    {
        let mut database = scratch.open();
        let mut chunk = database.begin().unwrap();
        for height in 1..=5 {
            chunk.put_block(&block(height, height % 3)).unwrap();
        }
        chunk.put_meta(&meta(27_668)).unwrap();
        chunk.put_state(&account_write(5, 0x21, 12)).unwrap();
        chunk
            .put_round(&RoundRow {
                round: 1,
                validators: vec![b32(3), b32(1)],
            })
            .unwrap();
        chunk
            .put_undo(&heartwood_database::UndoRow {
                height: 5,
                record: vec![4, 4],
            })
            .unwrap();
        chunk.commit().unwrap();
    }
    let database = scratch.open();
    assert_eq!(heights(&database), [1, 2, 3, 4, 5]);
    assert_eq!(database.meta().unwrap(), Some(meta(27_668)));
    assert_eq!(database.state_records().unwrap().accounts.len(), 1);
    assert_eq!(
        database.round(1).unwrap().unwrap().validators,
        vec![b32(3), b32(1)]
    );
    assert_eq!(database.undo(5).unwrap().unwrap().record, vec![4, 4]);
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn a_store_keeps_the_identity_of_its_chain() {
    let scratch = Scratch::new("restart-meta");
    let mut database = scratch.open();
    let mut chunk = database.begin().unwrap();
    chunk.put_meta(&meta(27_668)).unwrap();
    // The same identity again is accepted; another chain, genesis or state format is refused.
    chunk.put_meta(&meta(27_668)).unwrap();
    assert!(matches!(
        chunk.put_meta(&meta(27_669)),
        Err(DatabaseError::InvalidRow { .. })
    ));
    let mut other_genesis = meta(27_668);
    other_genesis.genesis_id = b32(0x44);
    assert!(matches!(
        chunk.put_meta(&other_genesis),
        Err(DatabaseError::InvalidRow { .. })
    ));
    let mut other_format = meta(27_668);
    other_format.state_format = 2;
    assert!(matches!(
        chunk.put_meta(&other_format),
        Err(DatabaseError::InvalidRow { .. })
    ));
    let mut other_schema = meta(27_668);
    other_schema.schema_version = 5;
    assert!(matches!(
        chunk.put_meta(&other_schema),
        Err(DatabaseError::InvalidRow { .. })
    ));
    chunk.commit().unwrap();
    // A reset forgets it.
    database.reset().unwrap();
    assert_eq!(database.meta().unwrap(), None);
    let mut chunk = database.begin().unwrap();
    chunk.put_meta(&meta(27_669)).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.meta().unwrap().unwrap().chain_id, 27_669);
}

#[test]
fn a_file_of_another_schema_version_is_refused() {
    let scratch = Scratch::new("restart-schema");
    drop(scratch.open());
    {
        let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
        raw.pragma_update(None, "user_version", 5).unwrap();
    }
    assert_eq!(
        Database::open(&scratch.settings()).unwrap_err(),
        DatabaseError::SchemaVersion {
            found: "5".to_owned(),
            expected: SCHEMA_VERSION
        }
    );
}

/// A store this build made, with blocks and its identity, whose stored schema number is then that
/// of the earlier release (2; nothing else in the file is changed), is refused at open with a text
/// that tells the operator what happened and what to do, and the file is left as it was. A file of
/// a later version is told apart, and is not told to be deleted.
#[test]
fn a_store_of_the_earlier_release_is_refused_with_the_way_out() {
    let scratch = Scratch::new("restart-schema-2");
    {
        let mut database = scratch.open();
        let mut chunk = database.begin().unwrap();
        for height in 1..=3 {
            chunk.put_block(&block(height, 0)).unwrap();
        }
        chunk.put_meta(&meta(27_670)).unwrap();
        chunk.commit().unwrap();
    }
    let stamp = |version: i64| {
        let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
        raw.pragma_update(None, "user_version", version).unwrap();
    };
    stamp(2);
    let refused = Database::open(&scratch.settings()).unwrap_err();
    assert_eq!(
        refused,
        DatabaseError::SchemaVersion {
            found: "2".to_owned(),
            expected: SCHEMA_VERSION
        }
    );
    assert_eq!(
        refused.to_string(),
        "the database has schema version 2; this node reads version 4: the store was written by an \
         earlier release, and this release does not upgrade it; delete the `database` directory of \
         the node's data directory (`heartwood env paths` prints the data directory) and nothing \
         else there (the forger's signing record is kept in it), then start the node again: it \
         syncs the chain again from the network"
    );
    let version: i64 = rusqlite::Connection::open(scratch.settings().path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2, "the refused file is not changed");
    stamp(5);
    let newer = Database::open(&scratch.settings()).unwrap_err().to_string();
    assert_eq!(
        newer,
        "the database has schema version 5; this node reads version 4: the store was written by a \
         newer release"
    );
}

/// A store of schema version 3 made the way an earlier build of this release made it: the schema of
/// that build (this build's, without the table of the decided recovery records and its index, which
/// were appended after it) in an empty file, stamped version 3. This build refuses it at open, with
/// a text that names the missing table and what the operator does, and leaves the file as it was.
#[test]
fn a_store_of_version_3_without_the_recovery_decisions_table_is_refused_with_the_way_out() {
    let marker = "-- The recovery records this chain decided";
    let cut = heartwood_database::connection::SCHEMA
        .find(marker)
        .expect("the table's statements come last");
    let earlier = &heartwood_database::connection::SCHEMA[..cut];
    assert!(earlier.ends_with("added below, in this version.\n\n"));
    let scratch = Scratch::new("restart-schema-3-earlier");
    let settings = scratch.settings();
    std::fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
    {
        let raw = rusqlite::Connection::open(&settings.path).unwrap();
        raw.execute_batch(earlier).unwrap();
        raw.pragma_update(None, "user_version", 3).unwrap();
    }
    let refused = Database::open(&settings).unwrap_err();
    assert_eq!(
        refused,
        DatabaseError::MissingTable {
            table: "recovery_decisions",
            version: 3
        }
    );
    assert_eq!(
        refused.to_string(),
        "the database has schema version 3 but no table recovery_decisions: the store was written \
         by an earlier build of this release, which did not create the table, and this release \
         does not add it; delete the `database` directory of the node's data directory \
         (`heartwood env paths` prints the data directory) and nothing else there (the forger's \
         signing record is kept in it), then start the node again: it syncs the chain again from \
         the network"
    );
    // A reader that opens the file first refuses it the same way.
    assert_eq!(Reader::open(&settings).unwrap_err(), refused);
    let raw = rusqlite::Connection::open(&settings.path).unwrap();
    let tables: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'recovery_decisions'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0, "the refused file is not changed");
    // After the remedy (the `database` directory deleted) the store opens again, empty.
    drop(raw);
    std::fs::remove_dir_all(settings.path.parent().unwrap()).unwrap();
    drop(scratch.open());
}

/// A store of schema version 3 that holds the table of the decided recovery records but not the table
/// of the set changes that took effect (made by a build before that table): refused at open, by the
/// writer and by a reader that opens first, with the text that names the second table.
#[test]
fn a_store_of_version_3_without_the_finality_changes_table_is_refused_with_the_way_out() {
    let marker = "-- Node-local: each set change that took effect";
    let schema = heartwood_database::connection::SCHEMA;
    let earlier = &schema[..schema
        .find(marker)
        .expect("the table's statements come last")];
    assert!(earlier.contains("CREATE TABLE recovery_decisions"));
    assert!(!earlier.contains("finality_changes"));
    let scratch = Scratch::new("restart-schema-3-changes");
    let settings = scratch.settings();
    std::fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
    {
        let raw = rusqlite::Connection::open(&settings.path).unwrap();
        raw.execute_batch(earlier).unwrap();
        raw.pragma_update(None, "user_version", 3).unwrap();
    }
    let refused = Database::open(&settings).unwrap_err();
    assert_eq!(
        refused,
        DatabaseError::MissingTable {
            table: "finality_changes",
            version: 3
        }
    );
    assert_eq!(
        refused.to_string(),
        "the database has schema version 3 but no table finality_changes: the store was written \
         by an earlier build of this release, which did not create the table, and this release \
         does not add it; delete the `database` directory of the node's data directory \
         (`heartwood env paths` prints the data directory) and nothing else there (the forger's \
         signing record is kept in it), then start the node again: it syncs the chain again from \
         the network"
    );
    assert_eq!(Reader::open(&settings).unwrap_err(), refused);
    let raw = rusqlite::Connection::open(&settings.path).unwrap();
    let tables: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'finality_changes'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0, "the refused file is not changed");
    // After the remedy (the `database` directory deleted) the store opens again, empty.
    drop(raw);
    std::fs::remove_dir_all(settings.path.parent().unwrap()).unwrap();
    drop(scratch.open());
}

/// A store of the current schema version that lacks one of the tables the version 3 of the finality
/// release appended (made by a damaged copy or an earlier build): refused at open by the writer and by a
/// reader that opens first, naming the table and the file's own version.
#[test]
fn a_store_of_the_current_version_without_an_appended_table_is_refused_with_the_way_out() {
    for table in ["recovery_decisions", "finality_changes"] {
        let scratch = Scratch::new(&format!("restart-schema-current-{table}"));
        let settings = scratch.settings();
        drop(scratch.open());
        {
            let raw = rusqlite::Connection::open(&settings.path).unwrap();
            raw.execute_batch(&format!("DROP TABLE {table};")).unwrap();
        }
        let refused = Database::open(&settings).unwrap_err();
        assert_eq!(
            refused,
            DatabaseError::MissingTable {
                table,
                version: SCHEMA_VERSION
            }
        );
        assert_eq!(Reader::open(&settings).unwrap_err(), refused);
        let raw = rusqlite::Connection::open(&settings.path).unwrap();
        let held: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(held, 0, "the refused file is not changed");
    }
}

#[test]
fn a_file_of_another_program_is_refused() {
    let scratch = Scratch::new("restart-foreign");
    let settings = scratch.settings();
    std::fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
    {
        let raw = rusqlite::Connection::open(&settings.path).unwrap();
        raw.execute_batch("CREATE TABLE notes (text TEXT)").unwrap();
    }
    assert!(matches!(
        Database::open(&settings),
        Err(DatabaseError::SchemaVersion { .. })
    ));
    // A directory that cannot be created is a typed error too.
    let blocked = Settings {
        path: scratch
            .dir
            .join("database")
            .join("blockchain.db")
            .join("x")
            .join("y"),
    };
    assert!(Database::open(&blocked).is_err());
}

#[test]
fn a_store_with_a_gap_or_a_stray_row_fails_its_integrity_check() {
    let scratch = Scratch::new("restart-integrity");
    {
        let mut database = scratch.open();
        fill(&mut database, 6);
        let mut chunk = database.begin().unwrap();
        chunk.put_state(&account_write(6, 0x21, 4)).unwrap();
        chunk.commit().unwrap();
        assert!(database.integrity().unwrap().is_ok());
    }
    // Plain SQL on synthetic rows: a block removed from the middle of the chain, and a balance row
    // of an account that has no record.
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    raw.pragma_update(None, "foreign_keys", "ON").unwrap();
    raw.execute("DELETE FROM blocks WHERE height = 3", [])
        .unwrap();
    raw.execute(
        "INSERT INTO balances (address, asset_id, amount) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            b32(0x99).as_slice(),
            b32(0).as_slice(),
            1u128.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
    drop(raw);
    let database = scratch.open();
    let report = database.integrity().unwrap();
    assert!(!report.is_ok());
    let text = report.problems.join(" | ");
    assert!(text.contains("without a gap"), "{text}");
    assert!(
        text.contains("balance rows of an account that has no record"),
        "{text}"
    );
}

#[test]
fn a_read_sees_the_rows_of_the_last_commit_only() {
    let scratch = Scratch::new("restart-readers");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let reader = rusqlite::Connection::open_with_flags(
        scratch.settings().path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let count = || -> i64 {
        reader
            .query_row("SELECT COUNT(*) FROM blocks", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(count(), 2);
    let mut chunk = database.begin().unwrap();
    chunk.put_block(&block(3, 0)).unwrap();
    assert_eq!(count(), 2, "a reader does not see an open chunk");
    chunk.commit().unwrap();
    assert_eq!(count(), 3);
}
