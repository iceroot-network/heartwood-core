//! Plain records for the writer's tests: every value is a legal one, built by hand.

#![allow(dead_code, clippy::missing_panics_doc)]

use std::path::PathBuf;

use heartwood_indexer::effects::{Change, Credit, Op, Sign};
use heartwood_indexer::{BlockRecord, TxRecord};

/// A scratch directory removed at the end of the test.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("heartwood-indexer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch(dir)
    }

    pub fn file(&self) -> PathBuf {
        self.0.join("index.sqlite")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const ROOT: [u8; 32] = [0; 32];

pub fn address(byte: u8) -> [u8; 32] {
    [byte; 32]
}

pub fn id(height: u32, branch: u8) -> [u8; 32] {
    let mut id = [branch; 32];
    id[..4].copy_from_slice(&height.to_be_bytes());
    id
}

pub fn credit_op(kind: &'static str, to: u8, amount: u128) -> Op {
    Op {
        kind,
        address: address(to),
        change: Some(Change {
            asset: ROOT,
            amount,
            sign: Sign::Credit,
        }),
        related: None,
    }
}

pub fn debit_op(kind: &'static str, from: u8, amount: u128) -> Op {
    Op {
        kind,
        address: address(from),
        change: Some(Change {
            asset: ROOT,
            amount,
            sign: Sign::Debit,
        }),
        related: None,
    }
}

/// A transaction record of `sender` that moves `amount` to `to` with a `fee`.
pub fn transfer(height: u32, at: u8, sender: u8, to: u8, amount: u128, fee: u128) -> TxRecord {
    let mut credit = credit_op("TRANSFER", to, amount);
    credit.related = Some(1);
    TxRecord {
        id: id(height, at.wrapping_add(100)),
        type_group: 1,
        type_id: 6,
        type_name: "TRANSFER",
        sender: address(sender),
        nonce: u64::from(at) + 1,
        fee,
        memo: String::new(),
        size: 120,
        bytes: vec![at; 120],
        operations: vec![
            debit_op("FEE", sender, fee),
            debit_op("TRANSFER", sender, amount),
            credit,
        ],
    }
}

/// The genesis block: 1,000 base units to account 1.
pub fn genesis() -> BlockRecord {
    let issue = TxRecord {
        id: id(1, 100),
        type_group: 0,
        type_id: 0,
        type_name: "GENESIS_ISSUE",
        sender: [0; 32],
        nonce: 0,
        fee: 0,
        memo: String::new(),
        size: 150,
        bytes: vec![0; 150],
        operations: vec![credit_op("GENESIS_ISSUE", 1, 1_000)],
    };
    BlockRecord {
        height: 1,
        id: id(1, 0),
        previous: [0x33; 32],
        timestamp: 0,
        version: 1,
        producer: [0; 32],
        round: 1,
        payload_length: 150,
        size: 400,
        total_fee: 0,
        reward: 0,
        burned_fees: 0,
        forger_payout: 0,
        payload_root: [1; 32],
        witness_root: [2; 32],
        economics_hash: [3; 32],
        missed: Vec::new(),
        transactions: vec![issue],
        block_operations: Vec::new(),
        credits: vec![Credit {
            index: 0,
            kind: "issue",
            address: address(1),
            sender: None,
            asset: ROOT,
            amount: 1_000,
        }],
        votes: Vec::new(),
        terms: Vec::new(),
        registrations: Vec::new(),
        keys: Vec::new(),
        nonces: Vec::new(),
        rounds: Vec::new(),
        statuses: Vec::new(),
        weights: Vec::new(),
        finality: None,
        assets: Default::default(),
    }
}

/// A block after `parent` (of branch `branch`) with one transfer from account 1 to account 2,
/// a donation of 10 to account 9 and a reward of 90 to account 7.
pub fn next(parent: &BlockRecord, branch: u8) -> BlockRecord {
    let height = parent.height + 1;
    let moved = transfer(height, 0, 1, 2, 100, 5);
    let donations = [(address(9), 10_u128)];
    BlockRecord {
        height,
        id: id(height, branch),
        previous: parent.id,
        timestamp: parent.timestamp + 8,
        version: 1,
        producer: address(7),
        round: 1,
        payload_length: 120,
        size: 500,
        total_fee: 5,
        reward: 100,
        burned_fees: 4,
        forger_payout: 90,
        payload_root: [4; 32],
        witness_root: [5; 32],
        economics_hash: [6; 32],
        missed: Vec::new(),
        transactions: vec![moved],
        block_operations: heartwood_indexer::effects::block_operations(&donations, address(7), 90),
        credits: {
            let mut credits = vec![Credit {
                index: 0,
                kind: "transfer",
                address: address(2),
                sender: Some(address(1)),
                asset: ROOT,
                amount: 100,
            }];
            credits.extend(heartwood_indexer::effects::block_credits(
                1,
                &donations,
                address(7),
                90,
            ));
            credits
        },
        votes: Vec::new(),
        terms: Vec::new(),
        registrations: Vec::new(),
        keys: Vec::new(),
        nonces: Vec::new(),
        rounds: Vec::new(),
        statuses: Vec::new(),
        weights: Vec::new(),
        finality: None,
        assets: Default::default(),
    }
}
