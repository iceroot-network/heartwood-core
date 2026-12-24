//! The schema version of the index file: a file of an earlier version is refused with a message
//! that names both versions and the way out, a file of this version opens again, the round
//! snapshots hold the seat's consensus key, version 5 holds the finality tables, version 6 the
//! tables of the asset release and version 8 the nonces a swap or a name claim raised. Version 7
//! is the mark of a version-6 index with sealed history, so a plain index skips it.
//!
//! The files of the earlier versions are made by running those schemas' statements
//! (`example/schema_v3.sql` to `example/schema_v6.sql`, the texts of versions 3 to 6 as they were)
//! and stamping the version; nothing in them is damaged.

mod common;

use common::Scratch;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::schema::SCHEMA_VERSION;
use heartwood_indexer::sse::EventReader;
use heartwood_indexer::{Index, IndexError};

/// The index file an earlier schema (`version` 3 to 6) made, with no block in it, where a node keeps
/// it: `<data>/indexer/index.sqlite`.
fn previous_file(scratch: &Scratch, version: u32) -> std::path::PathBuf {
    let file = scratch.0.join("data").join("indexer").join("index.sqlite");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let connection = rusqlite::Connection::open(&file).unwrap();
    let statements = match version {
        3 => include_str!("example/schema_v3.sql"),
        4 => include_str!("example/schema_v4.sql"),
        5 => include_str!("example/schema_v5.sql"),
        _ => include_str!("example/schema_v6.sql"),
    };
    connection.execute_batch(statements).unwrap();
    connection
        .pragma_update(None, "user_version", version)
        .unwrap();
    file
}

fn version_of(file: &std::path::Path) -> i64 {
    let connection = rusqlite::Connection::open(file).unwrap();
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

#[test]
fn an_index_file_of_an_earlier_version_is_refused_and_left_as_it_was() {
    assert_eq!(SCHEMA_VERSION, 8);
    for version in [6, 5, 4, 3] {
        let scratch = Scratch::new(&format!("schema-previous-{version}"));
        let file = previous_file(&scratch, version);
        let journal_mode = || {
            rusqlite::Connection::open(&file)
                .unwrap()
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap()
        };
        assert_eq!(journal_mode(), "delete");
        let before = std::fs::read(&file).unwrap();
        let refused = [
            heartwood_indexer::reader::check_existing(&file).err(),
            Index::open(&file).err(),
            Reader::open(&file, 2).err(),
            EventReader::open(&file).err(),
        ];
        for error in refused {
            let error = error.expect("a file of an earlier version is refused");
            assert!(matches!(
                error,
                IndexError::SchemaVersion { expected: 8, .. }
            ));
            let message = error.to_string();
            assert!(
                message.contains(&format!("schema version {version}")),
                "{message}"
            );
            assert!(message.contains("reads 8"), "{message}");
            assert!(message.contains("not converted"), "{message}");
            // The way out names the two directories of the indexer and keeps the rest of the data
            // directory (the forger's signing record lies there), and gives the real paths.
            let data = scratch.0.join("data");
            assert!(
                message.contains(&format!("delete {}", data.join("indexer").display())),
                "{message}"
            );
            assert!(
                message.contains(&format!("and {} (", data.join("database").display())),
                "{message}"
            );
            assert!(
                message.contains("and nothing else in the data directory"),
                "{message}"
            );
            assert!(message.contains("signing record"), "{message}");
            assert!(!message.contains("delete its data directory"), "{message}");
            // A relay or core of the same token keeps its store in that database directory, as
            // sections 12 and 19 of the operator guide say: the way out is only for an indexer
            // whose token is its own.
            assert!(
                message.contains("only for an indexer whose token is its own"),
                "{message}"
            );
            assert!(
                message.contains("a relay or core of the same token keeps its store in"),
                "{message}"
            );
        }
        assert_eq!(version_of(&file), i64::from(version));
        assert_eq!(journal_mode(), "delete");
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }
}

#[test]
fn a_version_6_index_with_sealed_history_is_refused_and_told_to_rebuild() {
    // A sealed index of version 6 is stamped 7 (the sealed history's own tables over version 6):
    // the indexer of version 8 does not read it as its own and gives the way out of any older file.
    let scratch = Scratch::new("schema-sealed-7");
    let file = previous_file(&scratch, 7);
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute_batch(heartwood_blockchain::sealing::INDEX_SCHEMA_STEP)
        .unwrap();
    let before = std::fs::read(&file).unwrap();
    let refused = [
        heartwood_indexer::reader::check_existing(&file).err(),
        Index::open(&file).err(),
        Reader::open(&file, 2).err(),
        EventReader::open(&file).err(),
    ];
    for error in refused {
        let error = error.expect("a sealed file of version 6 is refused");
        assert!(matches!(
            error,
            IndexError::SchemaVersion { expected: 8, .. }
        ));
        let message = error.to_string();
        assert!(message.contains("schema version 7"), "{message}");
        assert!(message.contains("reads 8"), "{message}");
        assert!(message.contains("not converted"), "{message}");
        let indexer = scratch.0.join("data").join("indexer");
        assert!(
            message.contains(&format!("delete {}", indexer.display())),
            "{message}"
        );
    }
    assert_eq!(version_of(&file), 7);
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn an_index_file_of_this_version_opens_again_and_holds_the_seat_key_column() {
    let scratch = Scratch::new("schema-current");
    std::fs::create_dir_all(&scratch.0).unwrap();
    drop(Index::open(&scratch.file()).unwrap());
    assert_eq!(version_of(&scratch.file()), 8);
    drop(Index::open(&scratch.file()).unwrap());
    let connection = rusqlite::Connection::open(scratch.file()).unwrap();
    let kind: String = connection
        .query_row(
            "SELECT type FROM pragma_table_info('round_snapshots') WHERE name = 'consensus_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kind, "BLOB");
    // The finality tables of version 5, each with the height of the block that derived its rows.
    for table in [
        "finality_heights",
        "finality_rounds",
        "finality_seats",
        "penalties",
    ] {
        let height: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = 'height'"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(height, 1, "{table}");
        assert!(
            heartwood_indexer::schema::DERIVED.contains(&table),
            "{table}"
        );
    }
    // The tables of versions 6 (the asset release) and 8, each with the height of the block that
    // derived its rows, so a revert takes its rows back.
    for table in [
        "native_assets",
        "asset_transactions",
        "locks",
        "lock_closures",
        "swaps",
        // version 8: the nonces a swap or a name claim raised for an account that did not send it
        "account_nonces",
    ] {
        let height: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = 'height'"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(height, 1, "{table}");
        assert!(
            heartwood_indexer::schema::DERIVED.contains(&table),
            "{table}"
        );
    }
}

#[test]
fn a_file_of_a_newer_version_is_not_told_to_be_deleted() {
    let newer = IndexError::SchemaVersion {
        file: std::path::PathBuf::from("/data/indexer/index.sqlite"),
        found: "9".to_owned(),
        expected: 8,
    };
    let message = newer.to_string();
    assert!(message.contains("newer indexer"), "{message}");
    assert!(!message.contains("delete"), "{message}");
}

#[test]
fn a_file_with_no_version_at_all_is_not_told_to_be_deleted() {
    // An empty file has the version 0 and no table: it is not an index of an older version.
    let scratch = Scratch::new("schema-none");
    std::fs::create_dir_all(&scratch.0).unwrap();
    drop(rusqlite::Connection::open(scratch.file()).unwrap());
    let errors = [
        Reader::open(&scratch.file(), 2).err(),
        EventReader::open(&scratch.file()).err(),
    ];
    for error in errors {
        let message = error
            .expect("a file with no version is refused")
            .to_string();
        assert!(message.contains("schema version 0"), "{message}");
        assert!(!message.contains("delete"), "{message}");
    }
}

/// The files a first start leaves when it is stopped while SQLite writes the new index in its
/// rollback journal mode: the file, part written, and a hot journal beside it. Only a connection
/// that may write rolls the journal back; the start's check must still read the file, then and at
/// every later start, and the writer then makes the index.
#[test]
fn an_index_whose_first_write_was_broken_off_is_rolled_back_and_made_at_the_next_start() {
    let (source, scratch) = (
        Scratch::new("index-hot-journal-source"),
        Scratch::new("index-hot-journal"),
    );
    std::fs::create_dir_all(&source.0).unwrap();
    std::fs::create_dir_all(&scratch.0).unwrap();
    let (from, to) = (source.file(), scratch.file());
    let journal = |path: &std::path::Path| {
        let mut name = path.as_os_str().to_owned();
        name.push("-journal");
        std::path::PathBuf::from(name)
    };
    let writer = rusqlite::Connection::open(&from).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA cache_size = 1;
             BEGIN; PRAGMA user_version = 8; CREATE TABLE t (x BLOB);
             INSERT INTO t VALUES (zeroblob(9000)); INSERT INTO t SELECT zeroblob(9000) FROM t;
             INSERT INTO t SELECT zeroblob(9000) FROM t; INSERT INTO t SELECT zeroblob(9000) FROM t;
             INSERT INTO t SELECT zeroblob(9000) FROM t;",
        )
        .unwrap();
    // The process ends here: its files are what it leaves.
    std::fs::copy(&from, &to).unwrap();
    std::fs::copy(journal(&from), journal(&to)).unwrap();
    drop(writer);
    assert!(std::fs::metadata(&to).unwrap().len() > 0);
    for start in ["the next start", "a start after it"] {
        heartwood_indexer::reader::check_existing(&to).expect(start);
    }
    assert!(!journal(&to).exists(), "the journal was rolled back");
    drop(Index::open(&to).expect("the writer makes the index"));
    assert_eq!(version_of(&to), 8);
}
