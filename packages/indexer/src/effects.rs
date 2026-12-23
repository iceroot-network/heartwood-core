//! What a block does to the history: its operations (`api.md`, section 5), its rows of the received
//! table (`indexer.md`, section 3), its votes and its reward-sharing terms, derived from the decoded
//! transactions and the block's economics and nothing else.
//!
//! The functions here are plain: they read decoded values and return records, so two indexers
//! at one block derive the same rows. The operations are the ones the node API derives for the
//! same transactions; the writer's reconciliation (the balance after each block equals the
//! state's) is what shows a difference.

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_primitives::AnyPublicKey;

/// The sign of a balance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// The account gains the amount.
    Credit,
    /// The account loses the amount.
    Debit,
}

impl Sign {
    /// The sign as stored: 1 or -1.
    pub const fn stored(self) -> i64 {
        match self {
            Sign::Credit => 1,
            Sign::Debit => -1,
        }
    }
}

/// The amount of a balance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    /// The asset's id.
    pub asset: [u8; 32],
    /// The magnitude, above zero except for a block-level donation of nothing.
    pub amount: u128,
    /// Credit or debit.
    pub sign: Sign,
}

/// One operation of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    /// The type name: an operation of `operations.md`, `FEE`, `REWARD` or `DONATION`.
    pub kind: &'static str,
    /// The one account it changes.
    pub address: [u8; 32],
    /// The balance change, when it has one.
    pub change: Option<Change>,
    /// The index of the operation this one relates to (a transfer's credit names its debit).
    pub related: Option<u32>,
}

/// One row of the received table, before its block and ordinal are known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credit {
    /// The transaction's position for `issue` and `transfer`, the block's transaction count for
    /// `donation` and `reward`.
    pub index: u32,
    /// `issue`, `transfer`, `donation` or `reward`.
    pub kind: &'static str,
    /// The credited address.
    pub address: [u8; 32],
    /// The sending account, for `transfer`.
    pub sender: Option<[u8; 32]>,
    /// The asset.
    pub asset: [u8; 32],
    /// The amount, above zero.
    pub amount: u128,
}

/// A vote transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteRow {
    /// The transaction's position.
    pub position: u32,
    /// The sender.
    pub voter: [u8; 32],
    /// The validators named and their shares, in body order; empty for a withdrawal.
    pub entries: Vec<(String, u16)>,
}

/// A `SHARE_DECLARE` transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermsRow {
    /// The transaction's position.
    pub position: u32,
    /// The declaring validator's account.
    pub validator: [u8; 32],
    /// The share in basis points.
    pub share_basis_points: u16,
    /// Days between payouts.
    pub interval_days: u8,
    /// The account the shares are paid from.
    pub payout: [u8; 32],
}

/// A `VALIDATOR_REGISTER` transaction with the name the account holds after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRow {
    /// The transaction's position.
    pub position: u32,
    /// The validator's account.
    pub address: [u8; 32],
    /// Its name.
    pub name: String,
}

/// One key event of a transaction (`indexer.md`, section 2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    /// The transaction's position.
    pub position: u32,
    /// The event's number inside the transaction.
    pub ordinal: u32,
    /// The account.
    pub account: [u8; 32],
    /// `account_key_carried`, `account_key_rotated`, `second_key_registered`,
    /// `second_key_rotated` or `multisig_registered`.
    pub event: &'static str,
    /// The new key's id, none for a multisig.
    pub key_id: Option<[u8; 32]>,
    /// The new key, none for a multisig.
    pub public_key: Option<Vec<u8>>,
    /// The multisig's threshold.
    pub threshold: Option<u8>,
    /// The multisig's members: key id and key, in member order.
    pub members: Vec<([u8; 32], Vec<u8>)>,
}

/// A nonce a transaction set for an account that did not send it: a swap's maker (its offer's
/// nonce plus one) and a name claim's holder (its authorization's nonce plus one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceRow {
    /// The transaction's position.
    pub position: u32,
    /// The account.
    pub account: [u8; 32],
    /// The account's nonce after the transaction.
    pub nonce: u64,
}

/// The nonces `transaction` at `position` raised for accounts other than its sender.
pub fn nonces_of(position: u32, transaction: &Transaction<Operation>) -> Vec<NonceRow> {
    let raised = |account: [u8; 32], bound: u64| NonceRow {
        position,
        account,
        nonce: bound.saturating_add(1),
    };
    match &transaction.unsigned().operation {
        Operation::Swap(swap) => vec![raised(
            *swap.offer().maker().as_bytes(),
            swap.offer().maker_nonce(),
        )],
        Operation::NameClaim(claim) => vec![raised(claim.holder, claim.holder_nonce)],
        _ => Vec::new(),
    }
}

/// One validator's place in a round's snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundRow {
    /// The round the snapshot seats.
    pub round: u32,
    /// The validator's account.
    pub validator: [u8; 32],
    /// Its rank among the active validators, from 1.
    pub rank: u32,
    /// Whether the rank was within the seats.
    pub seated: bool,
    /// Its weight at the snapshot.
    pub vote_weight: u128,
    /// The accounts that carried weight for it.
    pub voters: u32,
    /// The id of the consensus key of its seat for the round: only under rounds by slot, and only
    /// for a seated validator.
    pub consensus_key: Option<[u8; 32]>,
    /// The height of the state the snapshot was taken on: the height of the block that saves the
    /// row, or its parent's under rounds by slot, where the snapshot is the state before the block
    /// that opened the round. The transfers that fund a voter count up to this height, so the
    /// opening block's own transfers are not of a snapshot taken before it.
    pub snapshot_height: u32,
}

/// An opener's automatic resignation or a `VALIDATOR_RESIGN` transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusRow {
    /// A transaction position or the negative ordering key of an automatic resignation.
    pub position: i64,
    /// The validator's account.
    pub validator: [u8; 32],
    /// The status as stored: 0 active (a revocation), 1 resigned temporarily, 2 resigned
    /// permanently.
    pub status: u8,
}

impl StatusRow {
    /// Automatic resignations sort by account before transaction zero. The signed SQLite
    /// position holds the sign bit, the account's ordinal and the last silent round (low
    /// 32 bits), keeping the status codes and existing transaction positions unchanged.
    pub fn inactivity(ordinal: u8, validator: [u8; 32], round: u32) -> Self {
        Self {
            position: i64::MIN | (i64::from(ordinal) << 32) | i64::from(round),
            validator,
            status: 1,
        }
    }
}

/// What one voter gives a validator at a round's snapshot: the share of its ROOT balance that its
/// vote assigns to the validator (`votes.md`), above zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeightRow {
    /// The validator's account.
    pub validator: [u8; 32],
    /// The voter's account.
    pub voter: [u8; 32],
    /// The weight.
    pub weight: u128,
}

/// The ROOT asset id.
const ROOT: [u8; 32] = [0; 32];

fn change(kind: &'static str, address: [u8; 32], change: Change) -> Op {
    Op {
        kind,
        address,
        change: Some(change),
        related: None,
    }
}

fn credit(kind: &'static str, address: [u8; 32], asset: [u8; 32], amount: u128) -> Op {
    let sign = Sign::Credit;
    change(
        kind,
        address,
        Change {
            asset,
            amount,
            sign,
        },
    )
}

fn debit(kind: &'static str, address: [u8; 32], asset: [u8; 32], amount: u128) -> Op {
    let sign = Sign::Debit;
    change(
        kind,
        address,
        Change {
            asset,
            amount,
            sign,
        },
    )
}

/// The operations of a transaction, in the order of `api.md`, section 5: the fee when it is above
/// zero, then the body's.
pub fn operations_of(transaction: &Transaction<Operation>) -> Vec<Op> {
    let unsigned = transaction.unsigned();
    let sender = unsigned.sender;
    let mut ops: Vec<Op> = Vec::new();
    if unsigned.fee > 0 {
        ops.push(debit("FEE", sender, ROOT, unsigned.fee));
    }
    match &unsigned.operation {
        Operation::GenesisIssue(issue) => {
            for line in &issue.lines {
                ops.push(credit(
                    "GENESIS_ISSUE",
                    line.recipient,
                    issue.asset_id,
                    line.amount,
                ));
            }
        }
        Operation::Transfer(transfer) => {
            for line in &transfer.lines {
                let debit_index = u32::try_from(ops.len()).unwrap_or(u32::MAX);
                ops.push(debit("TRANSFER", sender, transfer.asset_id, line.amount));
                let mut credited =
                    credit("TRANSFER", line.recipient, transfer.asset_id, line.amount);
                credited.related = Some(debit_index);
                ops.push(credited);
            }
        }
        Operation::Burn(burn) => ops.push(debit("BURN", sender, burn.asset_id, burn.amount)),
        // One operation on the accused validator's account, with no amount (`api.md` section 5).
        Operation::Evidence(evidence) => ops.push(Op {
            kind: "EVIDENCE",
            address: evidence.accused(),
            change: None,
            related: None,
        }),
        other => ops.push(Op {
            kind: other.type_name(),
            address: sender,
            change: None,
            related: None,
        }),
    }
    ops
}

/// The rows of the received table that the transaction at `position` causes, in body order
/// ([`crate::received::credits_of_outputs`] is the one derivation).
pub fn credits_of(position: u32, transaction: &Transaction<Operation>) -> Vec<Credit> {
    let unsigned = transaction.unsigned();
    let (asset, outputs): ([u8; 32], Vec<([u8; 32], u128)>) = match &unsigned.operation {
        Operation::GenesisIssue(issue) => (
            issue.asset_id,
            (issue.lines.iter())
                .map(|line| (line.recipient, line.amount))
                .collect(),
        ),
        Operation::Transfer(transfer) => (
            transfer.asset_id,
            (transfer.lines.iter())
                .map(|line| (line.recipient, line.amount))
                .collect(),
        ),
        _ => return Vec::new(),
    };
    crate::received::credits_of_outputs(
        position,
        &crate::received::TxCredits {
            id: transaction.id().0,
            kind: unsigned.operation.type_name().to_owned(),
            sender: unsigned.sender,
            asset,
            outputs,
        },
    )
}

/// The block-level operations: one `DONATION` per donation in ascending address order, then one
/// `REWARD` on the producer when the payout is above zero. A donation of zero is an operation
/// (the node API lists it) and no row of the received table (a row is a positive credit).
pub fn block_operations(
    donations: &[([u8; 32], u128)],
    producer: [u8; 32],
    forger_payout: u128,
) -> Vec<Op> {
    let mut ops: Vec<Op> = (donations.iter())
        .map(|(recipient, amount)| credit("DONATION", *recipient, ROOT, *amount))
        .collect();
    if forger_payout > 0 {
        ops.push(credit("REWARD", producer, ROOT, forger_payout));
    }
    ops
}

/// The block-level rows of the received table, in table order: the donations in ascending address
/// order, then the producer's payout. Zero amounts have no row.
pub fn block_credits(
    count: u32,
    donations: &[([u8; 32], u128)],
    producer: [u8; 32],
    forger_payout: u128,
) -> Vec<Credit> {
    let row = |kind, address, amount| Credit {
        index: count,
        kind,
        address,
        sender: None,
        asset: ROOT,
        amount,
    };
    let mut credits: Vec<Credit> = (donations.iter())
        .filter(|(_, amount)| *amount > 0)
        .map(|(recipient, amount)| row("donation", *recipient, *amount))
        .collect();
    if forger_payout > 0 {
        credits.push(row("reward", producer, forger_payout));
    }
    credits
}

/// The vote, the terms or the registration the transaction carries, if it is one.
pub enum Carried {
    /// A `VOTE`.
    Vote(VoteRow),
    /// A `SHARE_DECLARE`.
    Terms(TermsRow),
    /// A `VALIDATOR_REGISTER`. It names the validator, or not (the account's name stands).
    Registration {
        /// The transaction's position.
        position: u32,
        /// The validator's account.
        address: [u8; 32],
        /// The name the registration gives, when it gives one.
        name: Option<String>,
    },
    /// A `NAME_REGISTER`: the sender holds the name from this transaction on.
    Name {
        /// The account.
        address: [u8; 32],
        /// The name.
        name: String,
    },
}

/// What the transaction at `position` carries for the vote, terms and registration tables.
pub fn carried_by(position: u32, transaction: &Transaction<Operation>) -> Option<Carried> {
    let unsigned = transaction.unsigned();
    let sender = unsigned.sender;
    match &unsigned.operation {
        Operation::Vote(vote) => Some(Carried::Vote(VoteRow {
            position,
            voter: sender,
            entries: (vote.entries.iter())
                .map(|entry| (entry.name.clone(), entry.basis_points))
                .collect(),
        })),
        Operation::ShareDeclare(terms) => Some(Carried::Terms(TermsRow {
            position,
            validator: sender,
            share_basis_points: terms.share_basis_points,
            interval_days: terms.interval_days,
            payout: terms.payout,
        })),
        Operation::ValidatorRegister(registration) => Some(Carried::Registration {
            position,
            address: sender,
            name: registration.name.clone(),
        }),
        Operation::NameRegister(name) => Some(Carried::Name {
            address: sender,
            name: name.clone(),
        }),
        _ => None,
    }
}

/// The status change the transaction at `position` makes, when it is a `VALIDATOR_RESIGN`.
pub fn status_of(position: u32, transaction: &Transaction<Operation>) -> Option<StatusRow> {
    let unsigned = transaction.unsigned();
    match &unsigned.operation {
        Operation::ValidatorResign(kind) => Some(StatusRow {
            position: i64::from(position),
            validator: unsigned.sender,
            status: match kind {
                ResignKind::Revoke => 0,
                ResignKind::Temporary => 1,
                ResignKind::Permanent => 2,
            },
        }),
        _ => None,
    }
}

fn key_row(position: u32, account: [u8; 32], event: &'static str, key: &AnyPublicKey) -> KeyRow {
    KeyRow {
        position,
        ordinal: 0,
        account,
        event,
        key_id: Some(key.key_id().0),
        public_key: Some(key.as_bytes().to_vec()),
        threshold: None,
        members: Vec::new(),
    }
}

/// The key events the transaction at `position` causes, in order: the key a nonce-1 transaction
/// carries, then what the operation does to the keys. Whether the carried key is the account's key
/// (the account had none yet) is for the writer to judge against the earlier events.
pub fn keys_of(position: u32, transaction: &Transaction<Operation>) -> Vec<KeyRow> {
    let unsigned = transaction.unsigned();
    let sender = unsigned.sender;
    let mut rows: Vec<KeyRow> = Vec::new();
    if let Some(key) = transaction.carried_key() {
        rows.push(key_row(position, sender, "account_key_carried", key));
    }
    match &unsigned.operation {
        Operation::SecondKeyRegister(second) => rows.push(key_row(
            position,
            sender,
            "second_key_registered",
            &second.key.key,
        )),
        Operation::KeyRotate(rotation) => {
            let event = match rotation.target {
                RotateTarget::Account => "account_key_rotated",
                RotateTarget::Second => "second_key_rotated",
            };
            rows.push(key_row(position, sender, event, &rotation.key.key));
        }
        Operation::MultisigRegister(registration) => rows.push(KeyRow {
            position,
            ordinal: 0,
            account: sender,
            event: "multisig_registered",
            key_id: None,
            public_key: None,
            threshold: Some(registration.threshold),
            members: (registration.members.iter())
                .map(|member| (member.key_id().0, member.as_bytes().to_vec()))
                .collect(),
        }),
        // A swap binds the key the offer's witness carried to the maker, which had none.
        Operation::Swap(swap) => {
            if let Some(key) = swap.carried_key() {
                rows.push(key_row(
                    position,
                    *swap.offer().maker().as_bytes(),
                    "account_key_carried",
                    key,
                ));
            }
        }
        _ => {}
    }
    for (ordinal, row) in rows.iter_mut().enumerate() {
        row.ordinal = u32::try_from(ordinal).unwrap_or(u32::MAX);
    }
    rows
}
