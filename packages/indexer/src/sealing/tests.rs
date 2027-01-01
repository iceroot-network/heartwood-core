//! Exercise the real split writer and HTTP controllers against a small primary
//! cursor fixture. No network preset or activation is changed.
#[path = "../../tests/support.rs"]
pub(crate) mod support;

use super::*;
use crate::reader::Reader;
use crate::{ChainPin, Index};
use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness, BodyEntry, summarise_body};
use heartwood_crypto::transactions::{MemberKey, builders::Builder};
use heartwood_primitives::{Amount, KeyRole};
use serde_json::json;
use support::{BlockSpec, Fixture, actor, block_id, genesis_transaction, hex, record, sign};

mod history_v1;

const HEIGHT: u32 = 7;

struct Pair {
    fixture: Fixture,
    db: Connection,
    source: StoredBlock,
    path: PathBuf,
}

fn physical(spec: &BlockSpec) -> (BlockRecord, StoredBlock) {
    let mut record = record(spec);
    let entries = spec
        .transactions
        .iter()
        .map(|tx| BodyEntry {
            id: tx.id().0,
            transaction: tx.bytes(),
            witness: tx.witness_bytes(),
        })
        .collect::<Vec<_>>();
    let summary = summarise_body(&entries).unwrap();
    record.payload_length = summary.payload_length;
    record.payload_root = summary.payload_root;
    record.witness_root = summary.witness_root;
    let mut header = BlockHeader::genesis(record.previous, &summary);
    header.height = record.height;
    header.total_fee = record.total_fee;
    let stored = heartwood_blockchain::stored_block(
        &header,
        BlockId::from_bytes(record.id),
        &BlockWitness::Genesis,
        &spec.transactions,
    )
    .unwrap();
    (record, stored)
}

fn pair(name: &str, legacy: bool) -> Pair {
    let alice = actor();
    let bob = actor();
    let val = *bob.address.as_bytes();
    let genesis = BlockSpec::new(1, val, vec![genesis_transaction(&[(&alice, 1_000_000)])]);
    // One sender, in account order. Its proof binds the same sequence as the registration.
    let mut account = 1_u64..;
    let payment = sign(
        &alice,
        &alice.secret,
        account.next().unwrap(),
        1,
        "",
        |builder| builder.transfer(&[(bob.address, Amount::new(9))]).unwrap(),
    );
    let second = actor();
    let later = sign(
        &alice,
        &alice.secret,
        account.next().unwrap(),
        1,
        "",
        |builder| builder.transfer(&[(bob.address, Amount::new(7))]).unwrap(),
    );
    let register = sign(
        &alice,
        &alice.secret,
        account.next().unwrap(),
        1,
        "",
        |builder| {
            let key = support::proven(&alice, builder.nonce(), KeyRole::Second, &second.secret);
            builder.second_key_register(key).unwrap()
        },
    );
    let (scope, rules) = (support::scope(), TxRules::default());
    let builder = Builder::new(
        alice.address,
        account.next().unwrap(),
        Amount::new(1),
        &scope,
        &rules,
    );
    let tx = builder.transfer(&[(bob.address, Amount::new(5))]).unwrap();
    let two = builder
        .sign(
            &tx,
            &[
                MemberKey {
                    member: 0,
                    secret: &alice.secret,
                },
                MemberKey {
                    member: 1,
                    secret: &second.secret,
                },
            ],
        )
        .unwrap();
    let block = BlockSpec::new(2, val, vec![payment, later, register, two]);
    pair_for(name, legacy, genesis, block)
}

fn pair_for(name: &str, legacy: bool, first: BlockSpec, second: BlockSpec) -> Pair {
    let mut fixture = Fixture::new(name);
    let data = fixture.path.parent().unwrap().join("instance");
    let path = data.join("indexer/index.sqlite");
    std::fs::create_dir_all(data.join("database")).unwrap();
    let db = Connection::open(primary_path(&path).unwrap()).unwrap();
    db.execute_batch("PRAGMA user_version=4; PRAGMA journal_mode=WAL;")
        .unwrap();
    assert!(Index::open_for(&path, Some(HEIGHT)).is_err());
    assert!(!path.exists());
    db.execute_batch("PRAGMA user_version=5;
      CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      INSERT INTO meta VALUES('chain_id','27668');
      CREATE TABLE seal_line(singleton INTEGER PRIMARY KEY,activation INTEGER,through INTEGER,last_id BLOB);
      CREATE TABLE blocks(height INTEGER PRIMARY KEY,id BLOB,previous_block BLOB,payload_root BLOB,
         witness_root BLOB,payload_length INTEGER, storage_tag INTEGER);").unwrap();
    db.execute("INSERT INTO seal_line VALUES(1,?,0,zeroblob(32))", [HEIGHT])
        .unwrap();

    let (genesis, genesis_stored) = physical(&first);
    let (block, mut source) = physical(&second);
    assert!(block.transactions.iter().map(|tx| tx.nonce).eq(1..=4));
    let mut index = Index::open_for(&path, (!legacy).then_some(HEIGHT)).unwrap();
    index
        .pin(&ChainPin {
            chain_id: 27_668,
            genesis_hash: genesis.id,
            ceremony_id: genesis.previous,
        })
        .unwrap();
    let epoch = index.stream_epoch().unwrap();
    for block in [&genesis, &block] {
        index
            .write_block(block, |_| Ok(()), true, Some(&TxRules::default()), false)
            .unwrap();
        db.execute(
            "INSERT INTO blocks VALUES(?,?,?,?,?,?,?)",
            params![
                block.height,
                block.id,
                block.previous,
                block.payload_root,
                block.witness_root,
                block.payload_length,
                u8::from(block.height > 1)
            ],
        )
        .unwrap();
    }
    if legacy {
        let tx = index.connection.transaction().unwrap();
        install(&tx, HEIGHT).unwrap();
        tx.commit().unwrap();
        drop(index);
        index = Index::open_for(&path, Some(HEIGHT)).unwrap();
    }
    assert_eq!(epoch, index.stream_epoch().unwrap());
    assert!(Index::open(&path).is_err());
    assert!(Reader::open(&path, 1).is_err());
    assert!(Index::open_for(&path, Some(HEIGHT + 1)).is_err());
    assert_eq!(
        line(index.connection(), HEIGHT).unwrap().last,
        genesis.previous
    );
    index
        .connection()
        .execute("UPDATE seal_line SET last_id=randomblob(32)", [])
        .unwrap();
    assert!(line(index.connection(), HEIGHT).is_err());
    index
        .connection()
        .execute("UPDATE seal_line SET last_id=?1", [genesis.previous])
        .unwrap();
    db.execute("UPDATE seal_line SET through=1,last_id=?", [genesis.id])
        .unwrap();
    let cursor = Candidate::prepare(
        index.connection(),
        HEIGHT,
        &genesis_stored,
        &fixture.context.milestones,
    )
    .unwrap();
    assert!(cursor.commit(&mut index.connection).unwrap());
    let split = split_block(&block, &TxRules::default()).unwrap();
    for (row, raw) in source.transactions.iter_mut().zip(split.rows) {
        row.bytes = raw;
    }
    fixture.index = index;
    fixture.context.reader = Reader::open_for(&path, 2, Some(HEIGHT)).unwrap();
    Pair {
        fixture,
        db,
        source,
        path,
    }
}

impl Pair {
    fn advance(&self) {
        self.db
            .execute_batch(
                "BEGIN IMMEDIATE;
            UPDATE blocks SET storage_tag=2 WHERE height=2;
            UPDATE seal_line SET through=2,last_id=(SELECT id FROM blocks WHERE height=2);
            COMMIT;",
            )
            .unwrap();
    }

    fn candidate(&self) -> Candidate {
        Candidate::prepare(
            self.fixture.index.connection(),
            HEIGHT,
            &self.source,
            &self.fixture.context.milestones,
        )
        .unwrap()
    }

    fn vector(&self) -> bool {
        self.fixture
            .index
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM block_witnesses WHERE height=2)",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
}

#[test]
fn full_read_then_lag_then_cleanup() {
    for (name, legacy) in [("history-split", false), ("history-inline", true)] {
        let mut pair = pair(name, legacy);
        let ask = json!({"block_identifier":{"index":2},"include_raw":true,"history_version":1});
        let reply = pair.fixture.ask("/block", ask.clone());
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        let full = &reply.body["block"]["transactions"][0]["metadata"];
        assert_eq!(full["witness_status"], "full");
        assert!(full["raw"].as_str().unwrap().len() > 6000);
        assert!(full.get("witness").is_some());
        assert_eq!(pair.vector(), !legacy);
        let events = pair.fixture.index.count("stream_events").unwrap();

        pair.advance();
        let old = pair
            .fixture
            .ask("/block", json!({"block_identifier":{"index":2}}));
        assert_eq!(old.body["details"]["refusal"], "history_version_required");
        let masked = pair.fixture.ask("/block", ask.clone());
        assert_eq!(masked.status, 200, "{:?}", masked.body);
        let txs = &masked.body["block"]["transactions"];
        let logical = &txs[0];
        assert_eq!(txs[2], reply.body["block"]["transactions"][2]);
        assert_eq!(txs[2]["metadata"]["witness_status"], "full");
        assert!(txs[2]["metadata"].get("raw").is_some());
        for position in [1, 3] {
            assert_eq!(txs[position]["metadata"]["witness_status"], "sealed");
            assert!(txs[position]["metadata"].get("size").is_none());
            assert!(
                reply.body["block"]["transactions"][position]["metadata"]
                    .get("size")
                    .is_some()
            );
        }
        let sealed = &logical["metadata"];
        assert_eq!(sealed["witness_status"], "sealed");
        for attr in ["unsigned", "carried_key", "witness_digest", "size"] {
            assert_eq!(sealed[attr], full[attr])
        }
        for attr in ["witness", "raw"] {
            assert!(sealed.get(attr).is_none())
        }
        assert_eq!(pair.vector(), !legacy);
        let search = pair.fixture.ask(
            "/search/transactions",
            json!({"history_version":1,
            "transaction_identifier":{"hash":hex(&pair.source.transactions[0].id)}}),
        );
        assert_eq!(&search.body["transactions"][0]["transaction"], logical);
        let single = pair.fixture.ask(
            "/block/transaction",
            json!({"include_raw":true,"history_version":1,
            "block_identifier":{"index":2,"hash":hex(&block_id(2))},
            "transaction_identifier":{"hash":hex(&pair.source.transactions[0].id)}}),
        );
        assert_eq!(&single.body["transaction"], logical);
        assert!(
            pair.candidate()
                .commit(&mut pair.fixture.index.connection)
                .unwrap()
        );
        assert!(!pair.vector());
        let known: Vec<bool> = pair
            .fixture
            .index
            .connection()
            .prepare("SELECT size_known FROM transactions WHERE height=2 ORDER BY position")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(known, [true, false, true, false]);
        assert_eq!(pair.fixture.ask("/block", ask).body, masked.body);
        assert_eq!(pair.fixture.index.count("stream_events").unwrap(), events);
        assert!(pair.fixture.index.revert_to(1).is_err());
        assert_eq!(
            line(pair.fixture.index.connection(), HEIGHT)
                .unwrap()
                .through,
            2
        );
        verify(pair.fixture.index.connection(), HEIGHT).unwrap();
    }
}

#[test]
fn stale_candidate_busy_writer_and_failed_cursor_leave_full_bytes() {
    let mut pair = pair("history-busy", false);
    pair.advance();
    let mut other = Connection::open(&pair.path).unwrap();
    let held = other
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    pair.fixture
        .index
        .connection
        .busy_timeout(Duration::ZERO)
        .unwrap();
    assert!(
        !pair
            .candidate()
            .commit(&mut pair.fixture.index.connection)
            .unwrap()
    );
    drop(held);
    let stale = pair.candidate();
    other
        .execute("UPDATE transactions SET size=size+1 WHERE height=2", [])
        .unwrap();
    assert!(stale.commit(&mut pair.fixture.index.connection).is_err());
    other
        .execute("UPDATE transactions SET size=size-1 WHERE height=2", [])
        .unwrap();
    other
        .execute_batch(
            "CREATE TRIGGER interrupted BEFORE UPDATE ON seal_line
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
    assert!(
        pair.candidate()
            .commit(&mut pair.fixture.index.connection)
            .is_err()
    );
    assert!(pair.vector());
    assert_eq!(
        line(pair.fixture.index.connection(), HEIGHT)
            .unwrap()
            .through,
        1
    );
    other.execute_batch("DROP TRIGGER interrupted").unwrap();
    assert!(
        pair.candidate()
            .commit(&mut pair.fixture.index.connection)
            .unwrap()
    );
}

#[test]
fn refuse_uncommitted_tip_pending_rebuild_and_missing_vector() {
    let pair = pair("history-inconsistent", false);
    let events = crate::sse::EventReader::open_for(&pair.path, Some(HEIGHT)).unwrap();
    let before = events.range().unwrap();
    assert!(before.is_some());
    let ask = json!({"block_identifier":{"index":2},"include_raw":true,"history_version":1});
    assert!(pair.fixture.index.begin_rebuild(true).unwrap());
    assert_eq!(pair.fixture.ask("/block", ask.clone()).status, 503);
    assert_eq!(events.range().unwrap_err(), IndexError::PrimaryPending);
    assert!(pair.fixture.index.begin_rebuild(false).unwrap());
    pair.fixture.index.finish_rebuild().unwrap();
    assert_eq!(events.range().unwrap(), before);
    pair.db
        .execute("UPDATE blocks SET id=zeroblob(32) WHERE height=2", [])
        .unwrap();
    assert_eq!(pair.fixture.ask("/block", ask.clone()).status, 503);
    assert_eq!(events.after(0, 10).unwrap_err(), IndexError::PrimaryPending);
    pair.db
        .execute("UPDATE blocks SET id=? WHERE height=2", [block_id(2)])
        .unwrap();
    pair.fixture
        .index
        .connection()
        .execute("DELETE FROM block_witnesses", [])
        .unwrap();
    assert_eq!(pair.fixture.ask("/block", ask).status, 500);
}

#[test]
fn rollback_of_unsealed_suffix_drops_vector_and_wrong_primary_refuses_cleanup() {
    let mut pair = pair("history-rollback", false);
    pair.source.transactions[0].id = [0; 32];
    assert!(
        Candidate::prepare(
            pair.fixture.index.connection(),
            HEIGHT,
            &pair.source,
            &pair.fixture.context.milestones
        )
        .is_err()
    );
    assert!(pair.vector());
    pair.fixture.index.revert_to(1).unwrap();
    assert!(!pair.vector());
    assert_eq!(
        line(pair.fixture.index.connection(), HEIGHT)
            .unwrap()
            .through,
        1
    );
}

#[test]
fn unconfigured_routes_keep_their_existing_field_set() {
    let fixture = Fixture::new("history-off");
    let reply = fixture.ask(
        "/block",
        json!({"block_identifier":{"index":1},"history_version":1}),
    );
    assert_eq!(reply.body["details"]["refusal"], "unknown_field");
}

#[test]
fn overlapping_snapshots_keep_their_witness_view_across_both_commits() {
    let pair = pair("history-snapshot", false);
    let context = &pair.fixture.context;
    let read = || {
        context.reader.read(|snap| {
            let view = || Body::read(snap.connection, 2, &context.milestones);
            assert!(!view()?.row(0)?.sealed);
            pair.advance();
            assert!(!view()?.row(0)?.sealed);
            context
                .reader
                .read(|new| {
                    let current = || Body::read(new.connection, 2, &context.milestones);
                    assert!(current()?.row(0)?.sealed);
                    let mut writer = Connection::open(&pair.path)?;
                    assert!(pair.candidate().commit(&mut writer)?);
                    assert!(current()?.row(0)?.sealed);
                    Ok(())
                })?
                .unwrap();
            assert!(!view()?.row(0)?.sealed);
            Ok(())
        })
    };
    assert!(read().unwrap().is_some());
    assert!(!pair.vector());
    let status = pair.fixture.ask("/indexer/status", json!({}));
    assert_eq!(
        status.body["sealing"],
        json!({"primary_cursor":2,"index_cursor":2,"lag":0})
    );
}

#[test]
fn refuse_inconsistent_search_columns_even_when_stored_bytes_are_intact() {
    let pair = pair("history-facts", false);
    let db = pair.fixture.index.connection();
    db.execute(
        "UPDATE transactions SET sender=zeroblob(32) WHERE height=2 AND position=1",
        [],
    )
    .unwrap();
    let ask = json!({"block_identifier":{"index":2},"history_version":1});
    assert_eq!(pair.fixture.ask("/block", ask).status, 500);
    pair.advance();
    assert!(
        Candidate::prepare(db, HEIGHT, &pair.source, &pair.fixture.context.milestones).is_err()
    );
    assert!(pair.vector());
}

#[test]
fn busy_checkpoint_reaches_the_scheduler_without_a_corruption_error() {
    let mut pair = pair("history-checkpoint", false);
    let mut reader = Connection::open(&pair.path).unwrap();
    let held = reader.transaction().unwrap();
    assert_eq!(line(&held, HEIGHT).unwrap().through, 1);
    let db = &mut pair.fixture.index.connection;
    let mut reclaim = Reclaim::default();
    db.execute("INSERT INTO meta VALUES('extra',x'01')", [])
        .unwrap();
    let error = reclaim.turn(db, 0).map_err(IndexError::from).unwrap_err();
    assert_eq!(error.to_string(), sealing::DatabaseError::Busy.to_string());
    assert_eq!(reclaim.busy, 1);
    drop(held);
    assert!(reclaim.turn(db, 0).unwrap());
    assert_eq!(reclaim.pending, 0);
    assert!(pair.vector());
}

/// The stopped upgrade of the database crate reads the two versions this indexer stamps: a plain
/// index beside a primary still to convert is a pair to finish, a sealed one is a reversed upgrade.
#[test]
fn the_stopped_upgrade_knows_the_versions_this_indexer_writes() {
    let fixture = Fixture::new("history-versions");
    let data = fixture.path.parent().unwrap().join("instance");
    let path = data.join("indexer/index.sqlite");
    std::fs::create_dir_all(data.join("database")).unwrap();
    Connection::open(primary_path(&path).unwrap())
        .unwrap()
        .execute_batch("PRAGMA user_version=4")
        .unwrap();
    let refused = |reason: &str| {
        let error = sealing::require_ready(&data, HEIGHT).unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    };
    let mut index = Index::open_for(&path, None).unwrap();
    refused("finish the stopped primary-first upgrade");
    let tx = index.connection.transaction().unwrap();
    install(&tx, HEIGHT).unwrap();
    tx.commit().unwrap();
    refused("reversed upgrade");
}

/// An index of version 6, or 7 (version 6 with sealed history), on a network with a sealing
/// height is not converted: the indexer and the stopped upgrade both say to clear it and let it be
/// built again, whatever the primary's version, and neither sends the user to the other.
#[test]
fn an_index_of_version_6_or_7_is_to_be_cleared_on_a_network_with_a_sealing_height() {
    let fixture = Fixture::new("history-earlier-index");
    let data = fixture.path.parent().unwrap().join("instance");
    let path = data.join("indexer/index.sqlite");
    std::fs::create_dir_all(data.join("indexer")).unwrap();
    std::fs::create_dir_all(data.join("database")).unwrap();
    let primary = Connection::open(primary_path(&path).unwrap()).unwrap();
    for (primary_version, old) in [(4, 6), (4, 7), (5, 6), (5, 7)] {
        primary
            .execute_batch(&format!("PRAGMA user_version={primary_version}"))
            .unwrap();
        if primary_version == 5 {
            primary
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS seal_line(singleton INTEGER PRIMARY KEY,
                     activation INTEGER, through INTEGER, last_id BLOB);",
                )
                .unwrap();
            primary
                .execute(
                    "INSERT OR IGNORE INTO seal_line VALUES (1, ?, 0, zeroblob(32))",
                    [HEIGHT],
                )
                .unwrap();
        }
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS t (x); PRAGMA user_version={old};"
            ))
            .unwrap();
        let case = format!("a primary of version {primary_version}, an index of version {old}");
        let Err(opened) = Index::open_for(&path, Some(HEIGHT)) else {
            panic!("{case}: the index was opened");
        };
        let upgrade = sealing::require_ready(&data, HEIGHT).unwrap_err();
        for said in [opened.to_string(), upgrade.to_string()] {
            assert!(said.contains("not converted"), "{case}: {said}");
            assert!(!said.contains("upgrade"), "{case}: {said}");
            assert!(!said.contains("unsupported store pair"), "{case}: {said}");
        }
    }
}
