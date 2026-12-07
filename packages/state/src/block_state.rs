//! A block's transactions and its producer's payout, applied to the ledger.
//!
//! Group ID2-B. The transactions are applied in order, each in a scope of its own whose undo log is
//! kept; the first refusal names the transaction's index. After them the payout is made: the
//! producer is credited `forger_payout` and each donation recipient its donation, ROOT's `issued`
//! grows by the block's full `reward` and `burned` by the burned fees, the subtotals follow, and the
//! producer's validator record counts the block. The final balances do not depend on the order of
//! the credits.
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::economics::BlockEconomics;
use crate::errors::{ApplyError, StateError};
use crate::handlers::{ApplyContext, BlockScope, TransactionHandlers};
use crate::ledger::Ledger;
use crate::undo::TxUndo;
use crate::validators::Production;

/// Apply `transactions` in order with what they read of the block (`block`), each in a scope of its own nested in
/// the caller's (the block's) scope. On the first refusal the ledger is restored to the state before that transaction and the
/// error names its index; the transactions before it stay applied, and the caller restores the
/// block's scope, which holds the images of all of them, so a refused block leaves the state as it
/// was. The block's scope must be open on the ledger: without one the images of the earlier
/// transactions have nowhere to go and a refused block cannot be taken back.
pub fn apply_transactions<H: TransactionHandlers>(
    handlers: &H,
    ctx: &ApplyContext<'_>,
    ledger: &mut Ledger,
    transactions: &[Transaction<Operation>],
    block: &mut BlockScope<'_>,
) -> Result<Vec<TxUndo>, ApplyError<H::Error>> {
    let mut undos = Vec::with_capacity(transactions.len());
    for (index, transaction) in transactions.iter().enumerate() {
        ledger.begin_scope();
        let outcome = handlers.apply(ctx, ledger, transaction, block);
        let log = ledger.end_scope();
        match outcome {
            Ok(()) => undos.push(log),
            Err(error) => {
                // A refusal that touched nothing has nothing to put back.
                if !log.is_empty() {
                    ledger.restore(&log)?;
                }
                return Err(ApplyError::Transaction { index, error });
            }
        }
    }
    Ok(undos)
}

/// The sum of the transactions' fees (checked), for the header's `total_fee` check and the
/// economics. A sum past 128 bits is `amount_overflow`.
pub fn total_fee(transactions: &[Transaction<Operation>]) -> Result<Amount, StateError> {
    transactions
        .iter()
        .try_fold(Amount::ZERO, |sum, transaction| {
            Ok(sum.checked_add(Amount::new(transaction.unsigned().fee))?)
        })
}

/// What a block's payout does to the ledger, in the order it is made. Derived from the block's
/// economics alone, so the counters and the credits can be checked without a ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutEffects {
    /// The credits in ROOT: the producer's `forger_payout` first, then each donation in the order
    /// of the milestone's list. A credit of 0 is left out: it creates no account (`state.md`).
    pub credits: Vec<(Address, Amount)>,
    /// `issued(ROOT)` grows by this, the block's full `reward`.
    pub issued: Amount,
    /// `burned(ROOT)` grows by this: the block's `burned_fees` and, for a withheld block, the
    /// producer's share of the reward (`withheld`).
    pub burned: Amount,
    /// ROOT's `donations` subtotal grows by this, the sum of the donation payouts.
    pub donated: Amount,
}

/// The effects of the payout of `economics`.
pub fn payout_effects(economics: &BlockEconomics) -> Result<PayoutEffects, StateError> {
    let donated = economics.donated()?;
    let credits = std::iter::once((economics.producer, economics.forger_payout))
        .chain(economics.donations.iter().copied())
        .filter(|(_, amount)| *amount != Amount::ZERO)
        .collect();
    Ok(PayoutEffects {
        credits,
        issued: economics.reward,
        burned: economics.burned_fees.checked_add(economics.withheld)?,
        donated,
    })
}

/// Count the block in the producer's production counters: one more block produced, its fees, the
/// burned part of them, its reward (donations included), the donations taken from it and its id.
/// All the sums are made before any is stored, so an overflow changes nothing.
pub fn count_block(
    production: &mut Production,
    economics: &BlockEconomics,
    block: &BlockId,
) -> Result<(), StateError> {
    let produced = production
        .produced
        .checked_add(1)
        .ok_or(StateError::Invariant("the produced counter overflows"))?;
    let forged_fees = production.forged_fees.checked_add(economics.total_fee)?;
    let burned_fees = production.burned_fees.checked_add(economics.burned_fees)?;
    let forged_rewards = production.forged_rewards.checked_add(economics.reward)?;
    let donations = production.donations.checked_add(economics.donated()?)?;
    *production = Production {
        produced,
        forged_fees,
        burned_fees,
        forged_rewards,
        donations,
        last_block: Some(*block.as_bytes()),
    };
    Ok(())
}

/// The effects of a block's payout on the ledger, without the producer's production counter: the
/// credits (the producer's payout, then each donation), `issued`, `burned` and ROOT's subtotals, in
/// that order. [`apply_payout`] is this call followed by the counter; a settlement of a block whose
/// producer is not a validator (a model-level replay of a rule record) makes this call alone, so the
/// order of the effects is written once, here.
pub fn apply_payout_effects(
    ledger: &mut Ledger,
    economics: &BlockEconomics,
) -> Result<(), StateError> {
    let effects = payout_effects(economics)?;
    for (address, amount) in &effects.credits {
        ledger.credit(*address, AssetId::ROOT, *amount)?;
    }
    ledger.record_issued(AssetId::ROOT, effects.issued)?;
    ledger.record_burned(AssetId::ROOT, effects.burned)?;
    // The burned-fees subtotal counts the fees only, never a withheld share (`economics.md`).
    ledger.record_block_subtotals(effects.issued, economics.burned_fees, effects.donated)
}

/// Make the block's payout (see the module documentation). It writes in steps through the ledger,
/// so the caller runs it inside the block's scope and restores that scope on any error; a failure
/// halfway leaves the credits and counters of the steps before it. The round's count of blocks
/// produced (which decides the next secondary reward) is the round state's, not this function's:
/// the machine records the block there.
pub fn apply_payout(
    ledger: &mut Ledger,
    economics: &BlockEconomics,
    block: &BlockId,
) -> Result<(), StateError> {
    apply_payout_effects(ledger, economics)?;
    ledger.modify_validator(economics.producer, |record| {
        count_block(&mut record.production, economics, block)
    })
}
