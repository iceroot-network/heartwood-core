//! Recover the independently configured index from the durable primary. This
//! follows the same path as the indexer role, without a peer or a network preset.
use crate::common::{CHAIN_ID, Net};
use heartwood_database::{ChainRead, Database};
use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, Ingest};
use std::sync::{Arc, Mutex};

pub fn check(net: &Net, database: &Database, tip: u32, through: u32) {
    let path = database
        .store_path()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("indexer/index.sqlite");
    let pin = ChainPin {
        chain_id: CHAIN_ID,
        genesis_hash: net.pinned.genesis_hash,
        ceremony_id: net.pinned.ceremony_id,
    };
    let mut index = Index::open_sealing(&path, database).unwrap();
    index.pin(&pin).unwrap();
    let epoch = index.stream_epoch().unwrap();
    let index = Arc::new(Mutex::new(index));
    let follower = IndexerObserver::new(
        Arc::clone(&index),
        Ingest::new(Arc::new(net.milestones.clone())),
        net.genesis.bytes.clone(),
        Health::new(),
    );
    follower.recover(database, net, &net.pinned, tip).unwrap();
    let events = {
        let index = index.lock().unwrap();
        let held = index.tip().unwrap().unwrap();
        assert_eq!(held.height, tip);
        assert_eq!(Some(held.id), database.block_id_at(tip).unwrap());
        let db = index.connection();
        let cursor: u32 = db
            .query_row("SELECT through FROM seal_line", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cursor, through);
        let wrong: u32 = db
            .query_row(
                "SELECT COUNT(*) FROM blocks WHERE storage_tag <> CASE WHEN height=1 THEN 0
             WHEN height<=? THEN 2 ELSE 1 END",
                [through],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(wrong, 0);
        let surplus: u32 = db
            .query_row(
                "SELECT COUNT(*) FROM block_witnesses WHERE height<=?",
                [through],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(surplus, 0);
        let body = database.history_at(48).unwrap().unwrap();
        assert_eq!(body.sealed, through >= 48);
        assert_eq!(body.stored.transactions.len(), 150);
        let mut records = db
            .prepare("SELECT id, bytes FROM transactions WHERE height=48 ORDER BY position")
            .unwrap();
        let mut rows = records.query([]).unwrap();
        for tx in &body.stored.transactions {
            let row = rows.next().unwrap().unwrap();
            let id: [u8; 32] = row.get(0).unwrap();
            assert_eq!(tx.id, id);
            if body.sealed {
                assert_eq!(tx.bytes, row.get::<_, Vec<u8>>(1).unwrap());
            }
        }
        assert!(rows.next().unwrap().is_none());
        index.count("stream_events").unwrap()
    };
    // An already caught-up observer checks the prefix without a second event.
    follower.recover(database, net, &net.pinned, tip).unwrap();
    let ready = index.lock().unwrap();
    assert_eq!(ready.stream_epoch().unwrap(), epoch);
    assert_eq!(ready.count("stream_events").unwrap(), events);
    assert_eq!(database.tip_height().unwrap(), Some(tip));
}
