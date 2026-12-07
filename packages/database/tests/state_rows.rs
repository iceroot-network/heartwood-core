//! The state tables: records stored whole and read back ascending, balances that follow their
//! account, the chain record that must name a stored block, the seated lists that follow the round
//! record, the clears. Synthetic records only: the store never reads inside one.

mod common;

use common::{Scratch, account_write, b32, block, chain_row, fill};
use heartwood_database::{
    BalanceRow, ChainRead, ChainWrite, DatabaseError, MilestoneEntryRow, MissedRow, RecordWrite,
    RoundRow, StateWrite, ValidatorVersionRow,
};

fn invalid(result: Result<(), DatabaseError>) {
    assert!(
        matches!(result, Err(DatabaseError::InvalidRow { .. })),
        "{result:?}"
    );
}

#[test]
fn records_read_back_whole_and_ascending_by_key() {
    let scratch = Scratch::new("state-order");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let mut write = account_write(2, 0x40, 3);
    write.accounts.push(RecordWrite {
        key: b32(0x10),
        record: Some(vec![1, 0, 0x10]),
    });
    write.accounts.push(RecordWrite {
        key: b32(0x90),
        record: Some(vec![1, 0, 0x90]),
    });
    write.validators = vec![RecordWrite {
        key: b32(0x40),
        record: Some(vec![5, 5]),
    }];
    write.key_index = vec![
        RecordWrite {
            key: b32(0xF0),
            record: Some(vec![6]),
        },
        RecordWrite {
            key: b32(0x02),
            record: Some(vec![7]),
        },
    ];
    write.names = vec![
        RecordWrite {
            key: b"bob".to_vec(),
            record: Some(vec![8]),
        },
        RecordWrite {
            key: b"al".to_vec(),
            record: Some(vec![9]),
        },
        RecordWrite {
            key: b"alice".to_vec(),
            record: Some(vec![10]),
        },
    ];
    write.name_holders = vec![b32(0x40), b32(0x10), b32(0x90)];
    let mut chunk = database.begin().unwrap();
    chunk.put_state(&write).unwrap();
    chunk.commit().unwrap();
    let state = database.state_records().unwrap();
    let keys: Vec<u8> = state.accounts.iter().map(|(key, _)| key[0]).collect();
    assert_eq!(keys, [0x10, 0x40, 0x90]);
    assert_eq!(state.accounts[1].1, vec![1, 0, 0x40]);
    assert_eq!(state.validators, vec![(b32(0x40), vec![5, 5])]);
    let index: Vec<u8> = state.key_index.iter().map(|(key, _)| key[0]).collect();
    assert_eq!(index, [0x02, 0xF0]);
    // Names order bytewise, a prefix before its extensions.
    let names: Vec<&[u8]> = state
        .names
        .iter()
        .map(|(name, _)| name.as_slice())
        .collect();
    assert_eq!(names, [b"al".as_slice(), b"alice", b"bob"]);
    assert_eq!(state.supply, vec![1, 0, 7]);
    assert_eq!(state.round, vec![1, 0, 9]);
    assert_eq!(state.chain, chain_row(2).record);
}

#[test]
fn a_record_is_replaced_or_deleted_by_a_later_write() {
    let scratch = Scratch::new("state-replace");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_state(&account_write(2, 0x21, 5)).unwrap();
    let mut second = account_write(3, 0x21, 6);
    second.accounts.push(RecordWrite {
        key: b32(0x30),
        record: Some(vec![3]),
    });
    second.balances.push(BalanceRow {
        address: b32(0x30),
        asset_id: b32(1),
        amount: u128::MAX,
    });
    chunk.put_state(&second).unwrap();
    chunk.commit().unwrap();
    let state = database.state_records().unwrap();
    assert_eq!(state.accounts.len(), 2);
    assert_eq!(state.chain, chain_row(3).record);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&StateWrite {
            accounts: vec![RecordWrite {
                key: b32(0x30),
                record: None,
            }],
            chain: Some(chain_row(3)),
            ..StateWrite::default()
        })
        .unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.state_records().unwrap().accounts.len(), 1);
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn balances_follow_their_account_and_a_zero_balance_has_no_row() {
    let scratch = Scratch::new("state-balances");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let mut chunk = database.begin().unwrap();
    // A balance row of an account that is not written, or is deleted, in the block.
    let orphan = StateWrite {
        balances: vec![BalanceRow {
            address: b32(0x21),
            asset_id: b32(0),
            amount: 1,
        }],
        ..StateWrite::default()
    };
    invalid(chunk.put_state(&orphan));
    let mut deleted = account_write(2, 0x21, 1);
    deleted.accounts[0].record = None;
    invalid(chunk.put_state(&deleted));
    invalid(chunk.put_state(&account_write(2, 0x21, 0)));
    let mut twice = account_write(2, 0x21, 1);
    twice.balances.push(twice.balances[0]);
    invalid(chunk.put_state(&twice));
    drop(chunk);
    // Rewriting an account replaces its balance rows: an asset it no longer holds has no row.
    let mut chunk = database.begin().unwrap();
    let mut first = account_write(1, 0x21, 5);
    first.balances.push(BalanceRow {
        address: b32(0x21),
        asset_id: b32(2),
        amount: 7,
    });
    chunk.put_state(&first).unwrap();
    chunk.put_state(&account_write(2, 0x21, 9)).unwrap();
    chunk.commit().unwrap();
    assert!(database.integrity().unwrap().is_ok());
    let reader = rusqlite::Connection::open_with_flags(
        scratch.settings().path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = reader
        .prepare("SELECT asset_id, amount FROM balances WHERE address = ?1")
        .unwrap()
        .query_map([b32(0x21).as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows, vec![(b32(0).to_vec(), 9u128.to_be_bytes().to_vec())]);
}

#[test]
fn the_chain_record_names_a_stored_block() {
    let scratch = Scratch::new("state-chain");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    invalid(chunk.put_state(&account_write(4, 0x21, 1)));
    let mut wrong_id = account_write(3, 0x21, 1);
    wrong_id.chain.as_mut().unwrap().block_id = b32(0x77);
    invalid(chunk.put_state(&wrong_id));
    // The store only accepts the matching name.
    chunk.put_state(&account_write(3, 0x21, 1)).unwrap();
    chunk.commit().unwrap();
}

#[test]
fn state_records_without_a_chain_record_are_not_read() {
    let scratch = Scratch::new("state-orphan");
    let mut database = scratch.open();
    fill(&mut database, 1);
    let mut chunk = database.begin().unwrap();
    chunk
        .put_state(&StateWrite {
            accounts: vec![RecordWrite {
                key: b32(0x21),
                record: Some(vec![1]),
            }],
            ..StateWrite::default()
        })
        .unwrap();
    chunk.commit().unwrap();
    assert!(matches!(
        database.state_records(),
        Err(DatabaseError::CorruptRow { .. })
    ));
    assert!(!database.integrity().unwrap().is_ok());
}

#[test]
fn seated_lists_are_kept_in_forging_order_and_trimmed_with_the_round_record() {
    let scratch = Scratch::new("state-rounds");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    invalid(chunk.put_round(&RoundRow {
        round: 1,
        validators: vec![],
    }));
    invalid(chunk.put_round(&RoundRow {
        round: 1,
        validators: vec![b32(1), b32(1)],
    }));
    let order = |round: u32| RoundRow {
        round,
        validators: vec![b32(9), b32(3), b32(7)],
    };
    chunk.put_round(&order(1)).unwrap();
    chunk.put_round(&order(2)).unwrap();
    let mut write = account_write(3, 0x21, 1);
    write.round = Some((2, vec![2]));
    chunk.put_state(&write).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.round(1).unwrap(), Some(order(1)));
    assert_eq!(database.round(2).unwrap(), Some(order(2)));
    assert_eq!(database.round(3).unwrap(), None);
    assert!(database.integrity().unwrap().is_ok());
    // A rollback to round 1 takes the seated list of round 2 with the round record.
    let mut chunk = database.begin().unwrap();
    let mut back = account_write(3, 0x21, 1);
    back.round = Some((1, vec![1]));
    chunk.put_state(&back).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.round(2).unwrap(), None);
    assert_eq!(database.round(1).unwrap(), Some(order(1)));
    // A round is replaced whole.
    let mut chunk = database.begin().unwrap();
    chunk
        .put_round(&RoundRow {
            round: 1,
            validators: vec![b32(3), b32(9)],
        })
        .unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        database.round(1).unwrap().unwrap().validators,
        vec![b32(3), b32(9)]
    );
}

#[test]
fn missed_slots_and_milestone_entries_follow_the_tip() {
    let scratch = Scratch::new("state-missed");
    let mut database = scratch.open();
    fill(&mut database, 6);
    let mut chunk = database.begin().unwrap();
    invalid(chunk.put_missed(&[MissedRow {
        timestamp: 500,
        height: 7,
        validator: b32(1),
    }]));
    invalid(chunk.put_milestone_entry(&MilestoneEntryRow {
        height: 7,
        digest: b32(1),
    }));
    chunk
        .put_missed(&[
            MissedRow {
                timestamp: 40,
                height: 5,
                validator: b32(2),
            },
            MissedRow {
                timestamp: 24,
                height: 3,
                validator: b32(1),
            },
        ])
        .unwrap();
    chunk
        .put_milestone_entry(&MilestoneEntryRow {
            height: 1,
            digest: b32(0xA1),
        })
        .unwrap();
    chunk
        .put_milestone_entry(&MilestoneEntryRow {
            height: 5,
            digest: b32(0xA5),
        })
        .unwrap();
    chunk.commit().unwrap();
    let missed: Vec<u32> = database
        .missed_blocks(0, 1_000)
        .unwrap()
        .iter()
        .map(|row| row.timestamp)
        .collect();
    assert_eq!(missed, [24, 40]);
    assert_eq!(database.milestone_entries().unwrap().len(), 2);
    // A rollback to height 4 takes the slot after block 5 and the entry at 5.
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(4).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.missed_blocks(0, 1_000).unwrap().len(), 1);
    assert_eq!(
        database.milestone_entries().unwrap(),
        vec![MilestoneEntryRow {
            height: 1,
            digest: b32(0xA1)
        }]
    );
}

/// `state clear` and `snapshot rollback` keep the applied milestone entries at or below the tip
/// they leave; a replay that adopts the configured entries deletes them all first.
#[test]
fn state_clear_keeps_the_applied_milestone_entries_and_a_replay_deletes_them() {
    let scratch = Scratch::new("state-clear-entries");
    let mut database = scratch.open();
    fill(&mut database, 6);
    let entries = [(1, 0xA1), (3, 0xA3), (5, 0xA5)].map(|(height, byte)| MilestoneEntryRow {
        height,
        digest: b32(byte),
    });
    let mut chunk = database.begin().unwrap();
    for entry in &entries {
        chunk.put_milestone_entry(entry).unwrap();
    }
    chunk.commit().unwrap();
    // `state clear`: every entry is at or below the tip, and every one stays.
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.milestone_entries().unwrap(), entries);
    // `snapshot rollback` to height 4: the entry above it goes with its block, the others stay.
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(4).unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.milestone_entries().unwrap(), entries[..2]);
    assert!(database.integrity().unwrap().is_ok());
    // A replay that adopts the configured entries deletes them all in its first chunk.
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.delete_milestone_entries().unwrap();
    chunk.commit().unwrap();
    assert!(database.milestone_entries().unwrap().is_empty());
}

#[test]
fn state_clear_empties_the_derived_tables_and_keeps_the_chain_and_node_local_rows() {
    let scratch = Scratch::new("state-clear");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    chunk.put_state(&account_write(3, 0x21, 4)).unwrap();
    chunk
        .put_round(&RoundRow {
            round: 1,
            validators: vec![b32(1)],
        })
        .unwrap();
    chunk
        .put_undo(&heartwood_database::UndoRow {
            height: 3,
            record: vec![1],
        })
        .unwrap();
    chunk
        .put_missed(&[MissedRow {
            timestamp: 8,
            height: 1,
            validator: b32(1),
        }])
        .unwrap();
    chunk
        .put_validator_version(&ValidatorVersionRow {
            validator: b32(1),
            round: 4,
            version: "1.2.3".into(),
        })
        .unwrap();
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    chunk.delete_state().unwrap();
    chunk.commit().unwrap();
    assert!(database.state_records().unwrap().chain.is_empty());
    assert_eq!(database.round(1).unwrap(), None);
    assert_eq!(database.undo_window().unwrap(), None);
    assert!(database.missed_blocks(0, 1_000).unwrap().is_empty());
    assert_eq!(
        database.blocks(1, 3, 400).unwrap(),
        vec![block(1, 1), block(2, 2), block(3, 0)]
    );
    assert_eq!(database.validator_versions().unwrap().len(), 1);
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn validator_versions_are_replaced_by_validator() {
    let scratch = Scratch::new("state-versions");
    let mut database = scratch.open();
    let mut chunk = database.begin().unwrap();
    for (validator, round, version) in [(2u8, 1u32, "0.1.0"), (1, 1, "0.1.0"), (2, 2, "0.2.0")] {
        chunk
            .put_validator_version(&ValidatorVersionRow {
                validator: b32(validator),
                round,
                version: version.to_owned(),
            })
            .unwrap();
    }
    chunk.commit().unwrap();
    let rows = database.validator_versions().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].validator, b32(1));
    assert_eq!((rows[1].round, rows[1].version.as_str()), (2, "0.2.0"));
}

#[test]
fn missed_slots_are_read_from_a_time_and_at_most_a_limit() {
    let scratch = Scratch::new("state-missed-page");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let mut chunk = database.begin().unwrap();
    let slots: Vec<MissedRow> = (1..=5)
        .map(|slot| MissedRow {
            timestamp: slot * 8,
            height: 3,
            validator: b32(0x77),
        })
        .collect();
    chunk.put_missed(&slots).unwrap();
    chunk.commit().unwrap();
    let times = |from, limit| -> Vec<u32> {
        database
            .missed_blocks(from, limit)
            .unwrap()
            .iter()
            .map(|row| row.timestamp)
            .collect()
    };
    assert_eq!(times(0, 100), [8, 16, 24, 32, 40]);
    assert_eq!(times(0, 2), [8, 16]);
    assert_eq!(times(17, 2), [24, 32]);
    assert_eq!(times(33, 100), [40]);
    assert!(times(0, 0).is_empty());
}
