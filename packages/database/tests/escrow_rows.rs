//! The escrow tables of schema version 4: the open entries stored whole beside the other state
//! rows, the derived index of every entry with its closing side (a block that closes an entry is
//! reverted by putting the row back, a block that opens one by the cascade), the filtered pages,
//! and the integrity checks. Synthetic records and plain SQL only.

mod common;

use common::{Scratch, account_write, b32, block, chain_row, fill};
use heartwood_database::{
    ChainRead, ChainWrite, DatabaseError, ESCROW_CLAIMED, ESCROW_HTLC, ESCROW_OPEN,
    ESCROW_REFUNDED, ESCROW_TIME_LOCK, EscrowClose, EscrowFilter, EscrowIndexRow, EscrowRole,
    RecordWrite, StateRead, StateWrite,
};

fn entry(id: u8, record: u8) -> RecordWrite<[u8; 32]> {
    RecordWrite {
        key: b32(id),
        record: Some(vec![7, record]),
    }
}

fn row(id: u8, kind: u8, height: u32, sender: u8, recipient: u8, asset: u8) -> EscrowIndexRow {
    EscrowIndexRow {
        escrow_id: b32(id),
        kind,
        asset_id: b32(asset),
        sender: b32(sender),
        recipient: b32(recipient),
        amount: u128::from(id) * 1_000,
        opened_height: height,
        opened_transaction: b32(id.wrapping_add(0x40)),
        state: ESCROW_OPEN,
        closed_height: None,
        closed_transaction: None,
        secret: None,
    }
}

fn write(height: u32, escrow: Vec<RecordWrite<[u8; 32]>>) -> StateWrite {
    StateWrite {
        escrow,
        asset_layer: Some(Some(vec![9])),
        ..account_write(height, 0x21, 5)
    }
}

#[test]
fn an_open_entry_and_the_marker_round_trip_and_a_close_deletes_the_record() {
    let scratch = Scratch::new("escrow-state");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&write(3, vec![entry(3, 1), entry(1, 2)]))
        .unwrap();
    chunk
        .put_escrow_index(&[
            row(1, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0),
            row(3, ESCROW_HTLC, 3, 0x10, 0x21, 0xA0),
        ])
        .unwrap();
    chunk.commit().unwrap();
    let stored = database.state_records().unwrap();
    assert_eq!(
        stored.escrow,
        vec![(b32(1), vec![7, 2]), (b32(3), vec![7, 1])]
    );
    assert_eq!(stored.asset_layer, Some(vec![9]));
    assert_eq!(database.escrow_record(&b32(3)).unwrap(), Some(vec![7, 1]));
    assert_eq!(database.escrow_record(&b32(2)).unwrap(), None);
    assert_eq!(database.escrow_records_page(None, 1).unwrap().len(), 1);
    assert_eq!(
        database.escrow_records_page(Some(&b32(1)), 5).unwrap(),
        vec![(b32(3), vec![7, 1])]
    );
    assert!(database.integrity().unwrap().is_ok());

    // The entry 1 is claimed in block 4: its record leaves the state, its index row is closed.
    let mut chunk = database.begin().unwrap();
    chunk.put_block(&block(4, 0)).unwrap();
    chunk
        .put_state(&StateWrite {
            escrow: vec![RecordWrite {
                key: b32(1),
                record: None,
            }],
            chain: Some(chain_row(4)),
            ..StateWrite::default()
        })
        .unwrap();
    chunk
        .close_escrow_index(&[EscrowClose {
            escrow_id: b32(1),
            state: ESCROW_CLAIMED,
            closed_height: 4,
            closed_transaction: b32(0x77),
            secret: Some(b32(0x55)),
        }])
        .unwrap();
    chunk.commit().unwrap();
    let closed = database.escrow_index_row(&b32(1)).unwrap().unwrap();
    assert_eq!(closed.state, ESCROW_CLAIMED);
    assert_eq!(
        (
            closed.closed_height,
            closed.closed_transaction,
            closed.secret
        ),
        (Some(4), Some(b32(0x77)), Some(b32(0x55)))
    );
    assert_eq!(database.state_records().unwrap().escrow.len(), 1);
    assert!(database.integrity().unwrap().is_ok());

    // Closing a closed entry, or an entry that was never opened, is refused.
    let mut chunk = database.begin().unwrap();
    let again = EscrowClose {
        escrow_id: b32(1),
        state: ESCROW_REFUNDED,
        closed_height: 4,
        closed_transaction: b32(0x78),
        secret: None,
    };
    assert!(matches!(
        chunk.close_escrow_index(std::slice::from_ref(&again)),
        Err(DatabaseError::InvalidRow { .. })
    ));
    let never = EscrowClose {
        escrow_id: b32(9),
        ..again
    };
    assert!(matches!(
        chunk.close_escrow_index(&[never]),
        Err(DatabaseError::InvalidRow { .. })
    ));
}

#[test]
fn deleting_the_blocks_above_reopens_what_they_closed_and_removes_what_they_opened() {
    let scratch = Scratch::new("escrow-revert");
    let mut database = scratch.open();
    fill(&mut database, 5);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&write(5, vec![entry(1, 1), entry(2, 2), entry(3, 3)]))
        .unwrap();
    chunk
        .put_escrow_index(&[
            row(1, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0),
            row(2, ESCROW_HTLC, 3, 0x10, 0x20, 0xA0),
            row(3, ESCROW_HTLC, 5, 0x11, 0x20, 0xA0),
        ])
        .unwrap();
    // Entry 1 is claimed in block 4, entry 2 refunded in block 5.
    chunk
        .close_escrow_index(&[
            EscrowClose {
                escrow_id: b32(1),
                state: ESCROW_CLAIMED,
                closed_height: 4,
                closed_transaction: b32(0x71),
                secret: None,
            },
            EscrowClose {
                escrow_id: b32(2),
                state: ESCROW_REFUNDED,
                closed_height: 5,
                closed_transaction: b32(0x72),
                secret: None,
            },
        ])
        .unwrap();
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(4).unwrap();
    chunk.commit().unwrap();
    // Block 5 is gone: entry 3, which it opened, is gone, and entry 2, which it closed, is open
    // again; entry 1 stays closed by block 4.
    assert_eq!(database.escrow_index_row(&b32(3)).unwrap(), None);
    let two = database.escrow_index_row(&b32(2)).unwrap().unwrap();
    assert_eq!(
        (
            two.state,
            two.closed_height,
            two.closed_transaction,
            two.secret
        ),
        (ESCROW_OPEN, None, None, None)
    );
    let one = database.escrow_index_row(&b32(1)).unwrap().unwrap();
    assert_eq!((one.state, one.closed_height), (ESCROW_CLAIMED, Some(4)));
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(3).unwrap();
    chunk.commit().unwrap();
    let one = database.escrow_index_row(&b32(1)).unwrap().unwrap();
    assert_eq!((one.state, one.closed_height), (ESCROW_OPEN, None));
}

#[test]
fn the_index_pages_and_filters_by_account_role_kind_state_and_asset() {
    let scratch = Scratch::new("escrow-filter");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&write(4, vec![entry(1, 1), entry(2, 2), entry(4, 4)]))
        .unwrap();
    chunk
        .put_escrow_index(&[
            row(1, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0),
            row(2, ESCROW_HTLC, 3, 0x20, 0x10, 0xA0),
            row(3, ESCROW_HTLC, 3, 0x10, 0x30, 0xB0),
            row(4, ESCROW_TIME_LOCK, 4, 0x30, 0x10, 0xB0),
        ])
        .unwrap();
    chunk
        .close_escrow_index(&[EscrowClose {
            escrow_id: b32(3),
            state: ESCROW_REFUNDED,
            closed_height: 4,
            closed_transaction: b32(0x73),
            secret: None,
        }])
        .unwrap();
    chunk.commit().unwrap();
    let ids = |filter: EscrowFilter| -> (Vec<[u8; 32]>, u64) {
        let (rows, total) = database.escrow_index_page(&filter, 0, 10).unwrap();
        (rows.iter().map(|r| r.escrow_id).collect(), total)
    };
    assert_eq!(
        ids(EscrowFilter::default()),
        (vec![b32(1), b32(2), b32(3), b32(4)], 4)
    );
    let by = |role| EscrowFilter {
        account: Some((b32(0x10), role)),
        ..EscrowFilter::default()
    };
    assert_eq!(ids(by(EscrowRole::Sender)), (vec![b32(1), b32(3)], 2));
    assert_eq!(ids(by(EscrowRole::Recipient)), (vec![b32(2), b32(4)], 2));
    assert_eq!(ids(by(EscrowRole::Either)).1, 4);
    assert_eq!(
        ids(EscrowFilter {
            state: Some(ESCROW_OPEN),
            kind: Some(ESCROW_HTLC),
            ..by(EscrowRole::Either)
        }),
        (vec![b32(2)], 1)
    );
    assert_eq!(
        ids(EscrowFilter {
            asset: Some(b32(0xB0)),
            state: Some(ESCROW_REFUNDED),
            ..EscrowFilter::default()
        }),
        (vec![b32(3)], 1)
    );
    // A page: the second entry only, with the total of the filter.
    let (page, total) = database
        .escrow_index_page(&EscrowFilter::default(), 1, 1)
        .unwrap();
    assert_eq!((page.len(), total, page[0].escrow_id), (1, 4, b32(2)));
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn a_cursor_read_pages_the_escrow_index_in_opening_order_and_reads_each_row_once() {
    let scratch = Scratch::new("escrow-cursor");
    let mut database = scratch.open();
    fill(&mut database, 5);
    let mut chunk = database.begin().unwrap();
    // Several entries at one height, written out of order, for two assets.
    chunk
        .put_escrow_index(&[
            row(5, ESCROW_TIME_LOCK, 3, 0x10, 0x20, 0xA0),
            row(2, ESCROW_TIME_LOCK, 3, 0x10, 0x20, 0xA0),
            row(9, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0),
            row(7, ESCROW_TIME_LOCK, 3, 0x10, 0x20, 0xA0),
            row(1, ESCROW_TIME_LOCK, 4, 0x10, 0x20, 0xA0),
            row(3, ESCROW_TIME_LOCK, 3, 0x10, 0x20, 0xB0),
        ])
        .unwrap();
    chunk.commit().unwrap();
    let filter = EscrowFilter {
        state: Some(ESCROW_OPEN),
        asset: Some(b32(0xA0)),
        ..EscrowFilter::default()
    };
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let rows = database.escrow_index_after(&filter, after, 2).unwrap();
        let Some(last) = rows.last() else { break };
        after = Some((last.opened_height, last.escrow_id));
        seen.extend(rows.iter().map(|row| row.escrow_id));
    }
    assert_eq!(seen, [b32(9), b32(2), b32(5), b32(7), b32(1)]);
    // From a place past the last row there is nothing.
    assert!(
        database
            .escrow_index_after(&filter, Some((4, b32(1))), 10)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_entry_indexed_twice_or_written_twice_is_refused_and_a_clear_empties_the_tables() {
    let scratch = Scratch::new("escrow-twice");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    assert!(matches!(
        chunk.put_state(&write(3, vec![entry(1, 1), entry(1, 2)])),
        Err(DatabaseError::InvalidRow { .. })
    ));
    chunk
        .put_escrow_index(&[row(1, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0)])
        .unwrap();
    assert!(matches!(
        chunk.put_escrow_index(&[row(1, ESCROW_TIME_LOCK, 3, 0x10, 0x20, 0xA0)]),
        Err(DatabaseError::InvalidRow { .. })
    ));
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        database
            .escrow_index_page(&EscrowFilter::default(), 0, 5)
            .unwrap()
            .1,
        0
    );
    database.reset().unwrap();
}

#[test]
fn the_integrity_check_names_each_contradiction_of_the_escrow_tables() {
    let scratch = Scratch::new("escrow-integrity");
    {
        let mut database = scratch.open();
        fill(&mut database, 3);
        let mut chunk = database.begin().unwrap();
        chunk.put_state(&write(3, vec![entry(1, 1)])).unwrap();
        chunk
            .put_escrow_index(&[row(1, ESCROW_TIME_LOCK, 2, 0x10, 0x20, 0xA0)])
            .unwrap();
        chunk.commit().unwrap();
        assert!(database.integrity().unwrap().is_ok());
    }
    let raw = rusqlite::Connection::open(scratch.settings().path).unwrap();
    // An open index row without its entry; an entry without an open index row; entries without
    // the layers' marker: plain values through SQL.
    raw.execute(
        "INSERT INTO escrow_index (escrow_id, kind, asset_id, sender, recipient, amount, \
         opened_height, opened_transaction, state) VALUES (?1, 1, ?2, ?2, ?2, ?3, 2, ?2, 0)",
        rusqlite::params![
            b32(2).as_slice(),
            b32(9).as_slice(),
            1u128.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
    raw.execute(
        "INSERT INTO escrow_entries (escrow_id, record) VALUES (?1, x'01')",
        [b32(8).as_slice()],
    )
    .unwrap();
    raw.execute("DELETE FROM asset_layer", []).unwrap();
    drop(raw);
    let database = scratch.open();
    let text = database.integrity().unwrap().problems.join(" | ");
    assert!(
        text.contains("open escrow index rows without an entry record"),
        "{text}"
    );
    assert!(
        text.contains("escrow entry records without an open index row"),
        "{text}"
    );
    assert!(
        text.contains("escrow entry records without the layers' marker"),
        "{text}"
    );
    // StateRead is the reader of the records.
    let _ = database.escrow_record(&b32(1));
}
