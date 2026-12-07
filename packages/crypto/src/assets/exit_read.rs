//! The reader of an exit from the transaction's bytes alone (`docs/spec/assets.md` section 4.10).
//!
//! A reader that has no state reports an exit with what the bytes say: the transaction id, the
//! sender, the asset, the amount, the memo, whether the asset is ROOT and the counter the exit
//! counts as. An exit that names ROOT counts as nothing (`counted_as` is `None`: the rule of the
//! handler refuses it); every other exit counts as `migrated_out`. A `BURN` that carries a memo is
//! not an exit. The label has this one home: a reader that lists exits calls this function, and
//! no test computes it for itself. No product code calls it yet; the vectors of the exit read
//! records do.

use heartwood_primitives::{Address, AssetId};

use crate::transactions::Transaction;
use crate::transactions::types::Operation;

/// The counter an exit is counted in.
pub const MIGRATED_OUT: &str = "migrated_out";

/// An exit as the transaction's bytes say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRead {
    /// The transaction id, in hexadecimal.
    pub transaction_id: String,
    /// The sender.
    pub sender: Address,
    /// The asset.
    pub asset: AssetId,
    /// The amount in base units.
    pub amount: u128,
    /// The memo, as the transaction carries it.
    pub memo: String,
    /// Whether the asset is ROOT.
    pub asset_is_root: bool,
    /// The counter the exit is counted in: `Some("migrated_out")`, or `None` for an exit of ROOT.
    pub counted_as: Option<&'static str>,
}

/// Read `transaction` as an exit: `None` when it is not an `ASSET_EXIT`.
pub fn read_exit(transaction: &Transaction<Operation>) -> Option<ExitRead> {
    let unsigned = transaction.unsigned();
    let Operation::AssetExit(exit) = &unsigned.operation else {
        return None;
    };
    let asset_is_root = exit.asset.is_root();
    Some(ExitRead {
        transaction_id: transaction.id().to_hex(),
        sender: Address::from_bytes(unsigned.sender),
        asset: exit.asset,
        amount: exit.amount(),
        memo: unsigned.memo.as_str().to_owned(),
        asset_is_root,
        counted_as: if asset_is_root {
            None
        } else {
            Some(MIGRATED_OUT)
        },
    })
}
