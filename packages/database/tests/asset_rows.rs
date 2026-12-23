//! The tables of the asset release (schema version 4): the asset records and the layer's marker
//! stored whole beside the other state rows, the derived index and exit rows that a deleted block
//! takes with it, the step that brings a file of version 3 to version 4, and the integrity checks
//! of the new tables. Synthetic records and plain SQL only: the store never reads inside a record.

mod common;

use common::{Scratch, account_write, b32, block, chain_row, fill};
use heartwood_database::connection::{SCHEMA, step_statements};
use heartwood_database::{
    AssetExitRow, AssetFilter, AssetIndexRow, ChainMeta, ChainRead, ChainWrite, Database,
    DatabaseError, Reader, RecordWrite, SCHEMA_VERSION, StateRead, StateWrite,
};

fn put(asset: u8, record: u8) -> RecordWrite<[u8; 32]> {
    RecordWrite {
        key: b32(asset),
        record: Some(vec![9, record]),
    }
}

fn index(asset: u8, height: u32, creator: u8, symbol: &[u8]) -> AssetIndexRow {
    AssetIndexRow {
        asset_id: b32(asset),
        transaction_id: b32(asset.wrapping_add(0x80)),
        height,
        creator: b32(creator),
        symbol: symbol.to_vec(),
    }
}

fn exit(asset: u8, height: u32, sequence: u16, amount: u128) -> AssetExitRow {
    AssetExitRow {
        transaction_id: {
            let mut id = b32(0xE0);
            id[0] = asset;
            id[1] = u8::try_from(height).unwrap_or(0);
            id[2] = u8::try_from(sequence).unwrap_or(0);
            id
        },
        height,
        sequence,
        asset_id: b32(asset),
        sender: b32(0x31),
        amount,
        memo: vec![0xAA, sequence.to_le_bytes()[0]],
    }
}

/// A write that adds the asset records `assets` and the marker, on top of one account.
fn asset_write(height: u32, assets: Vec<RecordWrite<[u8; 32]>>, marker: bool) -> StateWrite {
    StateWrite {
        assets,
        asset_layer: marker.then(|| Some(vec![1, 2, 3])),
        ..account_write(height, 0x21, 5)
    }
}

#[test]
fn an_asset_record_and_the_marker_round_trip_and_read_ascending() {
    let scratch = Scratch::new("asset-state");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&asset_write(
            3,
            vec![put(0x90, 1), put(0x10, 2), put(0x50, 3)],
            true,
        ))
        .unwrap();
    chunk.commit().unwrap();
    let stored = database.state_records().unwrap();
    assert_eq!(
        stored.assets,
        vec![
            (b32(0x10), vec![9, 2]),
            (b32(0x50), vec![9, 3]),
            (b32(0x90), vec![9, 1])
        ]
    );
    assert_eq!(stored.asset_layer, Some(vec![1, 2, 3]));
    assert_eq!(database.asset_record(&b32(0x50)).unwrap(), Some(vec![9, 3]));
    assert_eq!(database.asset_record(&b32(0x51)).unwrap(), None);
    // Pages: ascending by id, after a key.
    assert_eq!(database.asset_records_page(None, 2).unwrap().len(), 2);
    let after = database.asset_records_page(Some(&b32(0x10)), 5).unwrap();
    assert_eq!(
        after.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [b32(0x50), b32(0x90)]
    );
    assert!(database.integrity().unwrap().is_ok());
    // A later block replaces one record, deletes another and takes the marker back.
    let mut chunk = database.begin().unwrap();
    chunk.put_block(&block(4, 0)).unwrap();
    let write = StateWrite {
        assets: vec![
            put(0x10, 7),
            RecordWrite {
                key: b32(0x90),
                record: None,
            },
        ],
        asset_layer: Some(None),
        chain: Some(chain_row(4)),
        ..StateWrite::default()
    };
    chunk.put_state(&write).unwrap();
    chunk.commit().unwrap();
    let stored = database.state_records().unwrap();
    assert_eq!(
        stored.assets,
        vec![(b32(0x10), vec![9, 7]), (b32(0x50), vec![9, 3])]
    );
    assert_eq!(stored.asset_layer, None);
}

#[test]
fn a_key_written_twice_in_one_block_is_refused() {
    let scratch = Scratch::new("asset-twice");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let mut chunk = database.begin().unwrap();
    let refused = chunk.put_state(&asset_write(2, vec![put(0x10, 1), put(0x10, 2)], true));
    assert!(
        matches!(refused, Err(DatabaseError::InvalidRow { .. })),
        "{refused:?}"
    );
}

#[test]
fn the_index_and_exit_rows_round_trip_page_and_filter() {
    let scratch = Scratch::new("asset-derived");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&asset_write(4, vec![put(1, 1), put(2, 2), put(3, 3)], true))
        .unwrap();
    chunk
        .put_asset_index(&[
            index(2, 2, 0x70, b"BBB"),
            index(1, 2, 0x70, b"AAA"),
            index(3, 4, 0x71, b"AAA"),
        ])
        .unwrap();
    chunk
        .put_asset_exits(&[
            exit(1, 3, 0, 10),
            exit(1, 3, 1, 20),
            exit(1, 4, 0, 30),
            exit(2, 4, 1, 5),
        ])
        .unwrap();
    chunk.commit().unwrap();
    assert!(database.integrity().unwrap().is_ok());

    let row = database.asset_index_row(&b32(3)).unwrap().unwrap();
    assert_eq!(
        (row.height, row.creator, row.symbol.as_slice()),
        (4, b32(0x71), &b"AAA"[..])
    );
    assert_eq!(database.asset_index_row(&b32(9)).unwrap(), None);

    let (all, total) = database.asset_index_page(&AssetFilter::All, 0, 10).unwrap();
    assert_eq!(total, 3);
    // Creation order: height, then asset id.
    assert_eq!(
        all.iter().map(|r| r.asset_id).collect::<Vec<_>>(),
        [b32(1), b32(2), b32(3)]
    );
    let (page, total) = database.asset_index_page(&AssetFilter::All, 1, 1).unwrap();
    assert_eq!((page.len(), total), (1, 3));
    assert_eq!(page[0].asset_id, b32(2));
    let (by_creator, total) = database
        .asset_index_page(&AssetFilter::Creator(b32(0x70)), 0, 10)
        .unwrap();
    assert_eq!((by_creator.len(), total), (2, 2));
    let (by_symbol, total) = database
        .asset_index_page(&AssetFilter::Symbol(b"AAA".to_vec()), 0, 10)
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        by_symbol.iter().map(|r| r.asset_id).collect::<Vec<_>>(),
        [b32(1), b32(3)]
    );

    let (exits, total) = database.asset_exits(&b32(1), 0, 2).unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        exits
            .iter()
            .map(|e| (e.height, e.sequence, e.amount))
            .collect::<Vec<_>>(),
        [(3, 0, 10), (3, 1, 20)]
    );
    assert_eq!(exits[0].memo, vec![0xAA, 0]);
    let (rest, _) = database.asset_exits(&b32(1), 2, 2).unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].amount, 30);
    assert_eq!(database.asset_exits(&b32(2), 0, 5).unwrap().1, 1);
    assert_eq!(database.asset_exits(&b32(7), 0, 5).unwrap(), (vec![], 0));
}

#[test]
fn an_asset_indexed_twice_or_an_exit_stored_twice_is_refused() {
    let scratch = Scratch::new("asset-dup");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_asset_index(&[index(1, 2, 0x70, b"AAA")]).unwrap();
    assert!(matches!(
        chunk.put_asset_index(&[index(1, 3, 0x70, b"AAA")]),
        Err(DatabaseError::InvalidRow { .. })
    ));
    chunk.put_asset_exits(&[exit(1, 3, 0, 1)]).unwrap();
    assert!(matches!(
        chunk.put_asset_exits(&[exit(1, 3, 0, 1)]),
        Err(DatabaseError::InvalidRow { .. })
    ));
}

#[test]
fn deleting_the_blocks_above_deletes_their_derived_rows() {
    let scratch = Scratch::new("asset-cascade");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&asset_write(4, vec![put(1, 1), put(3, 3)], true))
        .unwrap();
    chunk
        .put_asset_index(&[index(1, 2, 0x70, b"AAA"), index(3, 4, 0x70, b"CCC")])
        .unwrap();
    chunk
        .put_asset_exits(&[exit(1, 3, 0, 10), exit(1, 4, 0, 30)])
        .unwrap();
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(3).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.asset_index_row(&b32(3)).unwrap(), None);
    assert!(database.asset_index_row(&b32(1)).unwrap().is_some());
    let (exits, total) = database.asset_exits(&b32(1), 0, 10).unwrap();
    assert_eq!((exits.len(), total), (1, 1));
    // The state rows are the caller's to write: the cascade is for derived rows only.
    assert_eq!(database.state_records().unwrap().assets.len(), 2);
}

#[test]
fn clearing_the_state_clears_the_asset_tables_and_a_reset_clears_all() {
    let scratch = Scratch::new("asset-clear");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&asset_write(3, vec![put(1, 1)], true))
        .unwrap();
    chunk.put_asset_index(&[index(1, 2, 0x70, b"AAA")]).unwrap();
    chunk.put_asset_exits(&[exit(1, 3, 0, 10)]).unwrap();
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.state_records().unwrap().assets, vec![]);
    assert_eq!(
        database
            .asset_index_page(&AssetFilter::All, 0, 5)
            .unwrap()
            .1,
        0
    );
    assert_eq!(database.asset_exits(&b32(1), 0, 5).unwrap().1, 0);
    // The blocks stay, so the replay can write the derived rows again.
    let mut chunk = database.begin().unwrap();
    chunk.put_asset_index(&[index(1, 2, 0x70, b"AAA")]).unwrap();
    chunk.commit().unwrap();
    database.reset().unwrap();
    assert_eq!(
        database
            .asset_index_page(&AssetFilter::All, 0, 5)
            .unwrap()
            .1,
        0
    );
}

/// The schema of a file as `sqlite_schema` lists it: type, name and SQL of every object.
fn schema_of(path: &std::path::Path) -> Vec<(String, String, Option<String>)> {
    let raw = rusqlite::Connection::open(path).unwrap();
    let mut statement = raw
        .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn meta_of(chain: u64, version: u32) -> ChainMeta {
    ChainMeta {
        schema_version: version,
        chain_id: chain,
        genesis_id: common::block_id(1),
        state_format: 1,
    }
}

/// A file made with the version-3 statements alone (what the release before this one wrote),
/// holding blocks, an account and its identity row.
fn version_three_file(scratch: &Scratch) {
    let settings = scratch.settings();
    std::fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
    let raw = rusqlite::Connection::open(&settings.path).unwrap();
    raw.pragma_update(None, "journal_mode", "WAL").unwrap();
    let (version_three, _) = SCHEMA.split_once("-- @@ version 4 @@").unwrap();
    raw.execute_batch(version_three).unwrap();
    raw.pragma_update(None, "user_version", 3).unwrap();
    raw.execute(
        "INSERT INTO meta (key, value) VALUES ('schema_version', '3')",
        [],
    )
    .unwrap();
}

/// A read-only open of a version-3 file before the node's first start (what `checkpoint verify`
/// does) is refused, and the text tells the operator that the node steps the file at its next
/// start, never to delete it. After the node's own open the same read works.
#[test]
fn a_reader_refuses_a_file_of_version_three_without_telling_to_delete_it() {
    let old = Scratch::new("step-read-first");
    version_three_file(&old);
    let Err(refused) = Reader::open(&old.settings()) else {
        panic!("a version-3 file is refused by a reader");
    };
    assert_eq!(
        refused,
        DatabaseError::SchemaVersion {
            found: "3".to_owned(),
            expected: SCHEMA_VERSION
        }
    );
    let text = refused.to_string();
    assert!(!text.contains("does not upgrade"), "{text}");
    assert!(!text.contains("delete the"), "{text}");
    assert_eq!(
        text,
        "the database has schema version 3; this node reads version 4: the node changes a store \
         of schema version 3 to version 4 in place at its next start; do not delete it: keep a \
         copy of the `database` directory of the node's data directory (`heartwood env paths` \
         prints the data directory), start the node once, then run the command again"
    );
    drop(old.open());
    Reader::open(&old.settings()).expect("the stepped file reads");
}

#[test]
fn a_file_of_version_three_is_stepped_and_has_the_schema_of_a_fresh_file() {
    let fresh = Scratch::new("step-fresh");
    drop(fresh.open());
    let old = Scratch::new("step-old");
    version_three_file(&old);
    // The version-3 file has none of the new tables.
    let before = schema_of(&old.settings().path);
    assert!(
        before
            .iter()
            .all(|(_, name, _)| !name.starts_with("asset_"))
    );
    drop(old.open());
    assert_eq!(
        schema_of(&old.settings().path),
        schema_of(&fresh.settings().path)
    );
    let raw = rusqlite::Connection::open(old.settings().path).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, i64::from(SCHEMA_VERSION));
    let stored: String = raw
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, SCHEMA_VERSION.to_string());
    // The step adds tables and their indexes and nothing else.
    let code: String = step_statements()
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let statements: Vec<&str> = code
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    assert!(statements.len() >= 8);
    assert!(
        statements
            .iter()
            .all(|s| s.starts_with("CREATE TABLE asset_")
                || s.starts_with("CREATE INDEX asset_")
                || s.starts_with("CREATE TABLE escrow_")
                || s.starts_with("CREATE INDEX escrow_")),
        "{statements:?}"
    );
}

#[test]
fn a_stepped_file_keeps_every_earlier_row_and_opens_again() {
    let scratch = Scratch::new("step-rows");
    // A store this build made, then put back to the shape of version 3: its new tables dropped
    // and its stored numbers set to 3 (plain SQL on synthetic rows).
    {
        let mut database = scratch.open();
        let mut chunk = database.begin().unwrap();
        for height in 1..=4 {
            chunk.put_block(&block(height, 0)).unwrap();
        }
        chunk.put_meta(&meta_of(27_700, SCHEMA_VERSION)).unwrap();
        chunk.put_state(&account_write(4, 0x21, 12)).unwrap();
        chunk.commit().unwrap();
    }
    {
        let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
        raw.execute_batch(
            "DROP TABLE asset_exits; DROP TABLE asset_index; DROP TABLE asset_records; \
             DROP TABLE asset_layer; DROP TABLE escrow_index; DROP TABLE escrow_entries; \
             UPDATE meta SET value = '3' WHERE key = 'schema_version';",
        )
        .unwrap();
        raw.pragma_update(None, "user_version", 3).unwrap();
    }
    let database = scratch.open();
    assert_eq!(
        database.meta().unwrap(),
        Some(meta_of(27_700, SCHEMA_VERSION))
    );
    assert_eq!(database.tip_height().unwrap(), Some(4));
    assert_eq!(database.state_records().unwrap().accounts.len(), 1);
    assert!(database.integrity().unwrap().is_ok());
    drop(database);
    // Opened again: nothing to step, nothing changes.
    let database = scratch.open();
    assert_eq!(database.tip_height().unwrap(), Some(4));
}

#[test]
fn a_file_of_version_three_with_another_stored_version_is_refused_unchanged() {
    let scratch = Scratch::new("step-mismatch");
    version_three_file(&scratch);
    {
        let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
        raw.execute("UPDATE meta SET value = '2'", []).unwrap();
    }
    assert!(matches!(
        Database::open(&scratch.settings()),
        Err(DatabaseError::SchemaVersion { .. })
    ));
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 3, "the refused file is not stepped");
}

#[test]
fn the_integrity_check_names_each_contradiction_of_the_asset_tables() {
    let scratch = Scratch::new("asset-integrity");
    {
        let mut database = scratch.open();
        fill(&mut database, 4);
        let mut chunk = database.begin().unwrap();
        chunk
            .put_state(&asset_write(4, vec![put(1, 1)], true))
            .unwrap();
        chunk.put_asset_index(&[index(1, 2, 0x70, b"AAA")]).unwrap();
        chunk.put_asset_exits(&[exit(1, 3, 0, 10)]).unwrap();
        chunk.commit().unwrap();
        assert!(database.integrity().unwrap().is_ok());
    }
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    raw.pragma_update(None, "foreign_keys", "ON").unwrap();
    // An index row of an asset with no record; an exit row of an asset with no index row; records
    // without the marker. Plain values written through SQL, as the restart test does.
    raw.execute(
        "INSERT INTO asset_index (asset_id, transaction_id, height, creator, symbol) \
         VALUES (?1, ?2, 2, ?3, x'41')",
        rusqlite::params![
            b32(2).as_slice(),
            b32(0x82).as_slice(),
            b32(0x70).as_slice()
        ],
    )
    .unwrap();
    raw.execute(
        "INSERT INTO asset_exits (transaction_id, height, sequence, asset_id, sender, amount, memo) \
         VALUES (?1, 3, 5, ?2, ?3, ?4, x'')",
        rusqlite::params![
            b32(0xEE).as_slice(),
            b32(9).as_slice(),
            b32(0x31).as_slice(),
            1u128.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
    raw.execute("DELETE FROM asset_layer", []).unwrap();
    drop(raw);
    let database = scratch.open();
    let report = database.integrity().unwrap();
    let text = report.problems.join(" | ");
    assert!(
        text.contains("asset index rows of an asset that has no record"),
        "{text}"
    );
    assert!(
        text.contains("asset exit rows of an asset that has no index row"),
        "{text}"
    );
    assert!(
        text.contains("asset records without the asset layer's marker"),
        "{text}"
    );
}

/// The index in the order of the asset id, which `/asset/list` shows: the same rows and counts as
/// the creation-order page, a different order, and a page cut from that order.
#[test]
fn the_index_pages_in_the_order_of_the_asset_id() {
    let scratch = Scratch::new("asset-by-id");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&asset_write(4, vec![put(1, 1), put(2, 2), put(3, 3)], true))
        .unwrap();
    // asset 3 is created first and asset 1 last, so the two orders differ
    chunk
        .put_asset_index(&[
            index(3, 2, 0x70, b"AAA"),
            index(2, 3, 0x71, b"BBB"),
            index(1, 4, 0x70, b"AAA"),
        ])
        .unwrap();
    chunk.commit().unwrap();
    let ids = |rows: &[heartwood_database::AssetIndexRow]| {
        rows.iter().map(|row| row.asset_id).collect::<Vec<_>>()
    };
    let (created, _) = database.asset_index_page(&AssetFilter::All, 0, 10).unwrap();
    assert_eq!(ids(&created), [b32(3), b32(2), b32(1)]);
    let (all, total) = database
        .asset_index_id_page(&AssetFilter::All, 0, 10)
        .unwrap();
    assert_eq!((ids(&all), total), (vec![b32(1), b32(2), b32(3)], 3));
    let (page, total) = database
        .asset_index_id_page(&AssetFilter::All, 1, 1)
        .unwrap();
    assert_eq!((ids(&page), total), (vec![b32(2)], 3));
    let (past, total) = database
        .asset_index_id_page(&AssetFilter::All, 5, 4)
        .unwrap();
    assert_eq!((past.len(), total), (0, 3));
    let (by_creator, total) = database
        .asset_index_id_page(&AssetFilter::Creator(b32(0x70)), 0, 10)
        .unwrap();
    assert_eq!((ids(&by_creator), total), (vec![b32(1), b32(3)], 2));
    let both = AssetFilter::CreatorSymbol(b32(0x70), b"AAA".to_vec());
    let (page, total) = database.asset_index_id_page(&both, 1, 1).unwrap();
    assert_eq!((ids(&page), total), (vec![b32(3)], 2));
    let wrong = AssetFilter::CreatorSymbol(b32(0x71), b"AAA".to_vec());
    assert_eq!(database.asset_index_page(&wrong, 0, 10).unwrap().1, 0);
    let (by_symbol, total) = database
        .asset_index_id_page(&AssetFilter::Symbol(b"AAA".to_vec()), 1, 10)
        .unwrap();
    assert_eq!((ids(&by_symbol), total), (vec![b32(3)], 2));
}
