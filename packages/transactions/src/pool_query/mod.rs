//! Pool entry: the checks a transaction must pass before it enters the pool, beyond the ones it
//! must pass to be applied (`operations.md`, section 7.12 Pool policy; `fees.md`, section 6).
//!
//! Used by the transaction pool crate: a claim against the holder's
//! confirmed state, a pending-transaction query, the fee floor before any signature is verified.
//! Nothing here is consensus. Every function composes the public stages of
//! [`handlers::transaction`](crate::handlers::transaction) and the operation rules; none of them
//! holds a rule of its own.
//!
//! - [`tx_rules`]: the decoder's rules from a milestone's values.
//! - [`judge_unsigned`], [`apply_unsigned`]: stages 3 and 4 of `operations.md` without any
//!   signature, and the same with the effects applied. A transaction that passes
//!   [`judge_unsigned`] and [`verify_signatures`] has the verdict of the full order.
//! - [`verify_signatures`]: stage 2 and stage 5, the only stages that verify a signature.
//! - [`check_pool_entry`]: the pool's own policy: a claim only against a holder with nothing
//!   pending, and no vote for a validator, nor revoke by one, that the attestations do not show
//!   online.

use heartwood_crypto::Params;
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{Transaction, TxRules, VoteLimits};
use heartwood_primitives::{Address, Name};
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::{registry, transaction};

// The pool's views of the asset release's checks that read the slot or the swap's offer.
pub mod swap;
pub mod time_lock;

pub use self::time_lock::SlotBounds;

/// Stages 3 and 4 as the pool admits `transaction`: [`judge_unsigned`] under the context of its
/// rule. A time-locked transaction is judged with the slot of its rule (`bounds`), a hash
/// time-locked one and a swap with the tip's finalized height `ctx` carries; any other operation is
/// judged exactly as [`judge_unsigned`] judges it.
pub fn admit(
    ctx: &ApplyContext<'_>,
    bounds: SlotBounds,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
) -> Result<(), TxError> {
    match &transaction.unsigned().operation {
        operation @ (Operation::TimeLockTransfer(_) | Operation::TimeLockClaim(_)) => {
            judge_unsigned(&bounds.context(ctx, operation), ledger, transaction)
        }
        _ => judge_unsigned(ctx, ledger, transaction),
    }
}

/// The rules the decoder reads a transaction by, from the milestone's values for the next block:
/// the listed formats, the longest transaction, the most witness entries and the vote limits. A
/// value the milestone does not set keeps the decoder's default. `EVIDENCE` is taken where the
/// values enforce finality; the genesis block's rules (`TxRules::for_genesis`) never take it. The
/// asset release's switches and time-lock bounds are the values' (all off on every network of this
/// release).
pub fn tx_rules(params: &Params) -> TxRules {
    let defaults = TxRules::default();
    TxRules {
        listed_formats: params
            .transaction_formats
            .clone()
            .unwrap_or(defaults.listed_formats),
        max_transaction_bytes: params
            .max_transaction_bytes
            .and_then(|bytes| usize::try_from(bytes).ok())
            .unwrap_or(defaults.max_transaction_bytes),
        max_witness_entries: params
            .multisig_max_keys
            .unwrap_or(defaults.max_witness_entries),
        in_genesis: false,
        evidence_active: heartwood_state::finality::enforces(params),
        seedbed: params.seedbed_features(),
        time_locks: TimeLockBounds::in_force(params),
        votes: params.vote.map_or(defaults.votes, |vote| VoteLimits {
            min_entries: usize::from(vote.min_entries),
            max_entries: usize::from(vote.max_entries),
            max_basis_points: vote.max_basis_points_per_validator,
            max_content_bytes: usize::from(vote.max_content_bytes),
        }),
    }
}

/// Stages 3 and 4 of `operations.md` against `ledger`, with no signature verified: the operation's
/// rules, then the roles of a carried key, the fee against the floor, the nonce and the ROOT
/// balance. The genesis issuance is never taken by a pool (`genesis_only`).
pub fn judge_unsigned(
    ctx: &ApplyContext<'_>,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
) -> Result<(), TxError> {
    let env = transaction::env_of(ctx, transaction)?;
    let operation = &transaction.unsigned().operation;
    if matches!(operation, Operation::GenesisIssue(_)) {
        return Err(Refusal::GenesisOnly.into());
    }
    registry::check(&env, ledger, operation)?;
    // The decoder has refused a sum that overflows, so this does not fail after a decode.
    let moved = registry::root_moved(operation)?;
    transaction::check_base(&env, ledger, moved)
}

/// [`judge_unsigned`], then the effects of the transaction on `ledger`: the common effects of
/// section 4 and the operation's own. It is the driver's `apply_transaction` without the two
/// stages that verify signatures, for a pool that has verified them (or will, on the view the
/// effects build). The caller opens a scope on `ledger` and restores it when it needs the
/// ledger unchanged.
pub fn apply_unsigned(
    ctx: &ApplyContext<'_>,
    ledger: &mut Ledger,
    transaction: &Transaction<Operation>,
) -> Result<(), TxError> {
    judge_unsigned(ctx, ledger, transaction)?;
    let env = transaction::env_of(ctx, transaction)?;
    transaction::apply_common_effects(&env, ledger)?;
    registry::effects(&env, ledger, &transaction.unsigned().operation)
}

/// Which stage verified a signature that did not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStage {
    /// Stage 2: the transaction's own witness (`witness_members`, `bad_signature`).
    Witness,
    /// Stage 5: a proof of possession in the body, or a claim's authorization (`bad_proof`,
    /// `bad_authorization`).
    Embedded,
}

/// A signature check that failed, with the stage that ran it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFailure {
    /// The stage.
    pub stage: SignatureStage,
    /// The verdict: a refusal, or [`TxError::Unjudged`] when the verifier is unavailable.
    pub error: TxError,
}

/// The two stages that verify signatures, against `ledger` (the view the transaction is judged
/// in): the witness against the sender's authentication record, then the proofs of the body or the
/// claim's authorization against the holder's record. The caller has run [`judge_unsigned`] on the
/// same view, so nothing is verified for a transaction that failed an earlier stage.
pub fn verify_signatures(
    ctx: &ApplyContext<'_>,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
) -> Result<(), SignatureFailure> {
    let fail = |stage| move |error| SignatureFailure { stage, error };
    let witness = SignatureStage::Witness;
    let env = transaction::env_of(ctx, transaction).map_err(fail(witness))?;
    transaction::check_witness(&env, ledger).map_err(fail(witness))?;
    registry::verify_embedded(&env, ledger, &transaction.unsigned().operation)
        .map_err(fail(SignatureStage::Embedded))
}

/// Whether the operation replaces the keys that sign for its sender's account: a key rotation, a
/// second key, a multisig conversion. A signature judged while such a transaction of the sender
/// is pending says nothing against whoever sent it (the key it was judged under may not be the
/// one in force when the pending transaction lands).
pub fn changes_keys(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::KeyRotate(_) | Operation::SecondKeyRegister(_) | Operation::MultisigRegister(_)
    )
}

/// The nonce of the last transaction of `sender` on `ledger`: 0 for an account that has sent
/// nothing or does not exist.
pub fn confirmed_nonce(ledger: &Ledger, sender: &[u8; 32]) -> u64 {
    ledger
        .account(&Address::from_bytes(*sender))
        .map_or(0, |account| account.nonce())
}

/// The balance rows `account` holds on `ledger`: one for each asset it holds a balance of, 0 for an
/// account that does not exist. An account keeps all its balances in one record, so the work of a
/// write to it grows with this number; the pool bounds it (`docs/spec/assets.md` section 13).
pub fn balance_rows(ledger: &Ledger, account: &[u8; 32]) -> usize {
    ledger
        .account(&Address::from_bytes(*account))
        .map_or(0, |held| held.balances().count())
}

/// The holder a name claim takes the name from; `None` for any other operation.
pub fn claim_holder(operation: &Operation) -> Option<[u8; 32]> {
    match operation {
        Operation::NameClaim(claim) => Some(claim.holder),
        _ => None,
    }
}

/// The recipients of a transfer, in order; empty for any other operation.
pub fn recipients(operation: &Operation) -> Vec<[u8; 32]> {
    match operation {
        Operation::Transfer(transfer) => transfer.lines.iter().map(|line| line.recipient).collect(),
        _ => Vec::new(),
    }
}

/// The pool's pending transactions, as the pool-entry checks read them.
pub trait PoolQuery {
    /// Whether the pool holds a transaction whose sender is `sender`.
    fn has_pending_from(&self, sender: &[u8; 32]) -> bool;
    /// Whether the pool holds a name claim whose holder is `holder`.
    fn has_pending_claim_for(&self, holder: &[u8; 32]) -> bool;
}

/// Which validators the attestations show online: the node-local record, which never enters
/// consensus.
pub trait OnlineValidators {
    /// Whether the validator with account `validator` has an entry.
    fn is_online(&self, validator: &[u8; 32]) -> bool;

    /// Whether the pool holds the validator with account `validator` to the online rule for a
    /// vote: it is seated in the current round or the next. A validator that no round seats is not
    /// expected online, because its forger can only attest through the relays that admit it. The
    /// default expects every validator, which is the earlier rule.
    fn expects_online(&self, _validator: &[u8; 32]) -> bool {
        true
    }
}

/// Why the pool's own policy does not take a transaction. None of these is a failure of whoever
/// sent it: they depend on what this node holds or has heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryRefusal {
    /// A vote names, or a revoke comes from, a validator the attestations do not show online
    /// (`ERR_OFFLINE`).
    Offline {
        /// The validator's account.
        validator: [u8; 32],
    },
    /// A claim whose holder has a transaction in the pool.
    HolderPending {
        /// The holder.
        holder: [u8; 32],
    },
    /// A claim for a holder that another claim is pending for.
    ClaimPending {
        /// The holder.
        holder: [u8; 32],
    },
}

/// The pool's policy for `transaction`, judged on `ledger` (the view the transaction is judged
/// in; for a claim, the confirmed state):
///
/// - a claim is refused while its holder has any transaction in the pool or another claim is
///   pending for the holder (`operations.md` 7.12, pool policy);
/// - a vote naming a validator that has not resigned, is expected online (seated in the current
///   round or the next, [`OnlineValidators::expects_online`]) and is not online, and a revoke by a
///   validator that is not online, are `ERR_OFFLINE` (the first validator in the order of the
///   vote); a vote naming a validator that no round seats is not judged against the record;
pub fn check_pool_entry(
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
    pool: &dyn PoolQuery,
    online: &dyn OnlineValidators,
) -> Result<(), EntryRefusal> {
    let sender = transaction.unsigned().sender;
    match &transaction.unsigned().operation {
        Operation::NameClaim(claim) => {
            if pool.has_pending_from(&claim.holder) {
                return Err(EntryRefusal::HolderPending {
                    holder: claim.holder,
                });
            }
            if pool.has_pending_claim_for(&claim.holder) {
                return Err(EntryRefusal::ClaimPending {
                    holder: claim.holder,
                });
            }
            Ok(())
        }
        Operation::Vote(vote) => {
            for entry in &vote.entries {
                let Ok(name) = Name::new(&entry.name) else {
                    continue;
                };
                let Some(account) = ledger.accounts().holder_of_name(&name) else {
                    continue;
                };
                let active = ledger
                    .validators()
                    .get(account)
                    .is_some_and(|record| record.status == ValidatorStatus::Active);
                if active
                    && online.expects_online(account.as_bytes())
                    && !online.is_online(account.as_bytes())
                {
                    return Err(EntryRefusal::Offline {
                        validator: *account.as_bytes(),
                    });
                }
            }
            Ok(())
        }
        Operation::ValidatorResign(ResignKind::Revoke) => {
            let is_validator = ledger
                .validators()
                .get(&Address::from_bytes(sender))
                .is_some();
            if is_validator && !online.is_online(&sender) {
                return Err(EntryRefusal::Offline { validator: sender });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
