//! Shared helpers of the store's tests: a scratch directory and plain synthetic rows. The rows
//! carry no key, signature or proof: they are bytes the store keeps whole.

#![allow(dead_code, clippy::indexing_slicing)]

use std::path::PathBuf;

use heartwood_database::{
    BlockRow, ChainRead, ChainRow, Database, RecordWrite, Settings, StateWrite, StoredBlock,
    TransactionRow,
};

/// A data directory in the system's temporary directory, removed when the value is dropped.
pub struct Scratch {
    pub dir: PathBuf,
}

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("heartwood-database-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch { dir }
    }

    pub fn settings(&self) -> Settings {
        Settings::in_data_dir(&self.dir)
    }

    pub fn open(&self) -> Database {
        Database::open(&self.settings()).expect("the store opens")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A 32-byte value made of one byte.
pub fn b32(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// The id of the synthetic block at `height`.
pub fn block_id(height: u32) -> [u8; 32] {
    let mut id = [0xB0; 32];
    id[..4].copy_from_slice(&height.to_le_bytes());
    id
}

/// A synthetic block at `height` with `transactions` transactions, following block `height - 1`.
pub fn block(height: u32, transactions: u32) -> StoredBlock {
    let previous = if height == 1 {
        b32(0xCE)
    } else {
        block_id(height - 1)
    };
    let rows = (0..transactions)
        .map(|sequence| {
            let mut id = [0x70; 32];
            id[..4].copy_from_slice(&height.to_le_bytes());
            id[4..8].copy_from_slice(&sequence.to_le_bytes());
            TransactionRow {
                id,
                block_height: height,
                sequence,
                sender: b32(0x51),
                type_group: 1,
                type_id: u16::try_from(sequence % 4).expect("small"),
                fee: u128::from(sequence) * 1_000_000_000_000_000_000,
                bytes: vec![0xEE; 40 + usize::try_from(sequence).expect("small")],
            }
        })
        .collect::<Vec<_>>();
    StoredBlock {
        block: BlockRow {
            height,
            id: block_id(height),
            version: 1,
            timestamp: height * 8,
            previous_block: previous,
            number_of_transactions: transactions,
            total_fee: rows.iter().map(|row| row.fee).sum(),
            reward: 1_800_000_000_000_000_000,
            payload_length: rows
                .iter()
                .map(|row| u32::try_from(row.bytes.len()).expect("small"))
                .sum(),
            payload_root: b32(0x11),
            witness_root: b32(0x12),
            economics_hash: b32(0x13),
            producer: b32(0x14),
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: b32(0),
            witness: vec![0, 0, 0],
        },
        transactions: rows,
    }
}

/// A chain record for the synthetic tip at `height`.
pub fn chain_row(height: u32) -> ChainRow {
    ChainRow {
        height,
        block_id: block_id(height),
        record: vec![1, 0, height.to_le_bytes()[0]],
    }
}

/// A state write of one account with one balance and the chain record at `height`.
pub fn account_write(height: u32, address: u8, amount: u128) -> StateWrite {
    StateWrite {
        accounts: vec![RecordWrite {
            key: b32(address),
            record: Some(vec![1, 0, address]),
        }],
        balances: vec![heartwood_database::BalanceRow {
            address: b32(address),
            asset_id: b32(0),
            amount,
        }],
        supply: Some(vec![1, 0, 7]),
        round: Some((1, vec![1, 0, 9])),
        chain: Some(chain_row(height)),
        ..StateWrite::default()
    }
}

/// Write blocks `1..=count` of the synthetic chain in one chunk.
pub fn fill(database: &mut Database, count: u32) {
    use heartwood_database::ChainWrite;
    let mut chunk = database.begin().expect("a chunk");
    for height in 1..=count {
        chunk
            .put_block(&block(height, height % 3))
            .expect("a block");
    }
    chunk.commit().expect("committed");
}

/// The heights the store holds.
pub fn heights(database: &Database) -> Vec<u32> {
    let tip = database.tip_height().expect("a read").unwrap_or(0);
    database
        .blocks(1, tip, heartwood_database::BLOCKS_PER_READ)
        .expect("blocks")
        .iter()
        .map(|stored| stored.block.height)
        .collect()
}
