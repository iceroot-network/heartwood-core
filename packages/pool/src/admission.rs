//! How a transaction is judged for the pool, and how a verdict becomes a [`Refusal`].
//!
//! The order is the cheap one: decode, size, duplicate, the fee floor (before any signature is
//! verified), then the operation's rules and the base rules on the sender's view without a
//! signature, then the pool's policy (a claim against a holder with something pending, a vote for
//! a validator that is not online), and then the proofs of the body. The witness of the
//! transaction is the exception: it is the cheapest decisive check, so it is verified against the
//! sender's confirmed record before the sender's view is built (`witness_first`). The rules follow the state admission rules
//! (`heartwood_transactions::pool_query`); nothing here restates one.

use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{DecodeError, Transaction, TxRules};
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::TxError;
use heartwood_transactions::handlers::registry;
use heartwood_transactions::handlers::transaction::{check_witness, env_of, fee_floor};
use heartwood_transactions::pool_query::{
    EntryRefusal, OnlineValidators, PoolQuery, SignatureStage, SlotBounds, admit, changes_keys,
    check_pool_entry,
};

use crate::check_budgets::Source;
use crate::errors::{PoolCode, Refusal};
use crate::evidence_checks::EvidenceChecks;
use crate::pool::PoolFinality;
use heartwood_transactions::handlers::system::evidence;

/// Decode `bytes` under `rules`, or say why the pool does not take them.
pub(crate) fn decode(bytes: &[u8], rules: &TxRules) -> Result<Transaction<Operation>, Refusal> {
    Transaction::<Operation>::decode(bytes, rules).map_err(|error| {
        let reason = error.code();
        let code = match error {
            DecodeError::TxTooLarge { .. } => PoolCode::TooLarge,
            DecodeError::ReservedType
            | DecodeError::UnknownType
            | DecodeError::GenesisTypeNotAllowed => PoolCode::Other,
            _ => PoolCode::BadData,
        };
        Refusal::new(code, reason, error.to_string())
    })
}

/// The fee against the floor of `fees.md`, which needs no ledger and no signature.
pub(crate) fn check_fee(
    ctx: &ApplyContext<'_>,
    transaction: &Transaction<Operation>,
) -> Result<(), Refusal> {
    let floor = fee_floor(ctx, transaction).map_err(|error| of_error(&error, None))?;
    let fee = transaction.unsigned().fee;
    if fee < floor {
        return Err(Refusal::new(
            PoolCode::LowFee,
            "fee_too_low",
            format!("fee_too_low: the fee {fee} is below the floor {floor}"),
        ));
    }
    Ok(())
}

/// What the judgement on a view needs besides the view.
pub(crate) struct Judgement<'a> {
    /// The rules of the next block.
    pub(crate) ctx: &'a ApplyContext<'a>,
    /// The slots the time-locked rules are judged at.
    pub(crate) slots: SlotBounds,
    /// The transaction.
    pub(crate) transaction: &'a Transaction<Operation>,
    /// The pool's pending transactions.
    pub(crate) pool: &'a dyn PoolQuery,
    /// The validators the attestations show online.
    pub(crate) online: &'a dyn OnlineValidators,
    /// Whether the sender has a key-changing transaction in the pool, which the view already
    /// holds: a signature judged on such a view counts against no one.
    pub(crate) key_change_pending: bool,
    /// Whether the witness was verified before the view was built ([`witness_first`]); the
    /// sender's refusal budget is charged for no other transaction.
    pub(crate) witness_checked: bool,
}

/// The transaction on `ledger`, the view it is judged in: stages 3 and 4 without signatures, the
/// pool's policy, then the signatures.
pub(crate) fn judge(judgement: &Judgement<'_>, ledger: &Ledger) -> Result<(), Refusal> {
    let Judgement {
        ctx,
        slots,
        transaction,
        pool,
        online,
        key_change_pending,
        witness_checked,
    } = judgement;
    admit(ctx, *slots, ledger, transaction).map_err(|error| of_error(&error, None))?;
    check_pool_entry(ledger, transaction, *pool, *online).map_err(of_entry)?;
    verify_proofs(ctx, ledger, transaction, *witness_checked).map_err(|failure| {
        // A proof of possession is bound to the sender, the nonce and the role by its own bytes,
        // and a claim's authorization is judged against the holder's confirmed record with the
        // holder's nonce matched (a stale one was refused before) and nothing of the holder
        // pending; the witness of a swap's offer likewise against the maker's: none depends on a
        // pending key change, so all are the sender's failure. A witness follows the sender's
        // keys, which a pending change of them may have moved.
        let attributable = failure.stage == SignatureStage::Embedded || !key_change_pending;
        of_error(&failure.error, Some((failure.stage, attributable)))
    })
}

/// The witness of `transaction` against the sender's confirmed record, before any view is built:
/// stage 2 of `operations.md` first, as a block judges it. `Ok(true)` when it verified,
/// `Ok(false)` when this check does not apply (the sender has no authentication record yet, whose
/// key the transaction carries, or has a key-changing transaction pending, which moves the keys the
/// witness is judged under: the view judges it then), `Err` with the refusal of a witness that
/// does not hold, which counts against whoever sent it when the nonce is the sender's next
/// (`next_nonce`). Only a transaction whose witness verified here is counted against its sender
/// when the view refuses it at stage 3 or 4: a witness that was not verified first says nothing of
/// who sent the bytes. `off_nonce_check` takes one of the checks the pool allows at a tip for a
/// transaction whose nonce is not the next, and says whether one remained.
pub(crate) fn witness_first(
    ctx: &ApplyContext<'_>,
    confirmed: &Ledger,
    transaction: &Transaction<Operation>,
    key_change_pending: bool,
    next_nonce: u64,
    mut off_nonce_check: impl FnMut() -> bool,
) -> Result<bool, Refusal> {
    let Ok(env) = env_of(ctx, transaction) else {
        return Ok(false);
    };
    let recorded = confirmed
        .account(&env.sender)
        .is_some_and(|account| account.auth().authentication().is_some());
    if key_change_pending || !recorded {
        return Ok(false);
    }
    // A nonce that is not the sender's next is refused at stage 4 on any view, so its witness is
    // verified only while the pool's bound for such checks at this tip lasts: it is then refused
    // on its nonce, as it would be after the check.
    if transaction.unsigned().nonce != next_nonce && !off_nonce_check() {
        return Ok(false);
    }
    match check_witness(&env, confirmed) {
        Ok(()) => Ok(true),
        // It counts against whoever sent it where the nonce is the sender's next: a transaction
        // of an older nonce may have been valid under keys that have since changed.
        Err(error) => Err(of_error(
            &error,
            Some((
                SignatureStage::Witness,
                transaction.unsigned().nonce == next_nonce,
            )),
        )),
    }
}

/// The signature checks of a judgement on its view: the witness unless [`witness_first`] verified
/// it, then the proofs of the body or the claim's authorization.
fn verify_proofs(
    ctx: &ApplyContext<'_>,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
    witness_checked: bool,
) -> Result<(), heartwood_transactions::pool_query::SignatureFailure> {
    use heartwood_transactions::pool_query::{SignatureFailure, verify_signatures};
    if !witness_checked {
        return verify_signatures(ctx, ledger, transaction);
    }
    let fail = |error| SignatureFailure {
        stage: SignatureStage::Embedded,
        error,
    };
    let env = env_of(ctx, transaction).map_err(fail)?;
    registry::verify_embedded(&env, ledger, &transaction.unsigned().operation).map_err(fail)
}

/// The refusal of a sender whose refusals at this tip passed the budget: no view is built.
pub(crate) fn refusal_budget_spent() -> Refusal {
    Refusal::new(
        PoolCode::Retry,
        "view_unavailable",
        "view_unavailable: this sender's transactions were refused too often at this tip; send it again later",
    )
}

/// The refusal of a peer that has had its share of views built at this tip for transactions whose
/// witness was not verified first: no view is built.
pub(crate) fn unchecked_views_spent() -> Refusal {
    Refusal::new(
        PoolCode::Retry,
        "view_unavailable",
        "view_unavailable: this peer's transactions needed too many views at this tip; send it again later",
    )
}

/// The refusal of evidence from a peer whose verifications failed too often at this block: the
/// witnesses are not verified.
pub(crate) fn evidence_budget_spent() -> Refusal {
    Refusal::new(
        PoolCode::Retry,
        "view_unavailable",
        "view_unavailable: evidence from this peer failed verification too often at this block; send it again later",
    )
}

/// The refusal of a judgement whose view cannot be built now.
pub(crate) fn view_unavailable() -> Refusal {
    Refusal::new(
        PoolCode::Retry,
        "view_unavailable",
        "view_unavailable: the sender's pending transactions cannot be applied now; send it again later",
    )
}

/// Stage 3 of an `EVIDENCE` on the confirmed `ledger`, with the round and height of the next
/// block (`operations.md` 7.14).
pub(crate) fn evidence_stage_three(
    ctx: &ApplyContext<'_>,
    finality: Option<&PoolFinality<'_>>,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
) -> Result<(), Refusal> {
    judge_evidence(
        ctx,
        finality,
        ledger,
        transaction,
        |_| false,
        &mut EvidenceChecks::default(),
        Source::Local,
    )
    .map(drop)
}

/// An `EVIDENCE` for the pool (`api.md` section 3): stage 3, then one per accused (`pending` tells
/// whether one against the accused is held: `evidence_pending`), then stage 5. A pool on a chain
/// that does not enforce finality judges none. The witnesses are verified last, and for a peer
/// only while its failed verifications at this block are within `EVIDENCE_CHECK_BUDGET`: beyond
/// it the answer is `view_unavailable` without a verification.
pub(crate) fn judge_evidence(
    ctx: &ApplyContext<'_>,
    finality: Option<&PoolFinality<'_>>,
    ledger: &Ledger,
    transaction: &Transaction<Operation>,
    pending: impl Fn(&[u8; 32]) -> bool,
    checks: &mut EvidenceChecks,
    source: Source,
) -> Result<(), Refusal> {
    let (Some(finality), Operation::Evidence(body)) = (finality, &transaction.unsigned().operation)
    else {
        return Err(Refusal::new(
            PoolCode::Other,
            "internal_error",
            "internal_error: an evidence outside a chain that enforces finality",
        ));
    };
    let mut delta = finality.opened();
    let scope = finality.scope(&mut delta, ctx.height, ctx.params);
    let judged = evidence::judge(&scope, ledger, body).map_err(|error| of_error(&error, None))?;
    if pending(judged.accused().as_bytes()) {
        return Err(Refusal::new(
            PoolCode::Apply,
            "evidence_pending",
            "evidence_pending: an evidence against the same validator is already in the pool",
        ));
    }
    let id = transaction.id();
    if let Some(refusal) = checks.refusal(&id, ctx.height, finality.round) {
        return Err(refusal);
    }
    if checks.budget_spent(source, ctx.height, finality.round) {
        return Err(evidence_budget_spent());
    }
    checks.count_verification();
    let error = match evidence::verify(ctx, &scope, ledger, &judged) {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    let refusal = of_error(&error, None);
    if refusal.code != PoolCode::Retry {
        checks.charge(source);
    }
    // Only a witness that does not verify is kept: it is a verdict on the object itself.
    if refusal.reason == "evidence_signature" {
        checks.remember(id, refusal.clone(), ctx.height, finality.round);
    }
    Err(refusal)
}

/// Whether the sender's pending transactions change the keys that sign for it.
pub(crate) fn key_change_among<'a>(
    pending: impl IntoIterator<Item = &'a Transaction<Operation>>,
) -> bool {
    pending
        .into_iter()
        .any(|transaction| changes_keys(&transaction.unsigned().operation))
}

/// The refusal for a verdict of the rules. `signature` is the stage and the attribution of a
/// verdict that comes from a signature check.
pub(crate) fn of_error(error: &TxError, signature: Option<(SignatureStage, bool)>) -> Refusal {
    match error {
        TxError::Refused(refusal) => {
            let reason = refusal.code();
            let code = match reason {
                "fee_too_low" => PoolCode::LowFee,
                "witness_members" | "bad_signature" => PoolCode::BadWitness,
                "bad_proof" | "bad_authorization" | "offer_invalid_signature" => PoolCode::BadProof,
                _ => PoolCode::Apply,
            };
            let attributable = matches!(code, PoolCode::BadWitness | PoolCode::BadProof)
                && signature.is_some_and(|(_, attributable)| attributable);
            Refusal::new(code, reason, reason).attributed(attributable)
        }
        TxError::Unjudged => Refusal::new(
            PoolCode::Retry,
            "verifier_unavailable",
            "verifier_unavailable: the signature verifier is unavailable in this process",
        ),
        TxError::State(_) => Refusal::new(
            PoolCode::Other,
            "internal_error",
            "internal_error: the state could not judge the transaction",
        ),
    }
}

fn of_entry(refusal: EntryRefusal) -> Refusal {
    match refusal {
        EntryRefusal::Offline { .. } => Refusal::new(
            PoolCode::Offline,
            "validator_offline",
            "validator_offline: a validator lacks the required online evidence",
        ),
        EntryRefusal::HolderPending { .. } => Refusal::new(
            PoolCode::Apply,
            "holder_pending",
            "holder_pending: the holder of the name has a transaction in the pool",
        ),
        EntryRefusal::ClaimPending { .. } => Refusal::new(
            PoolCode::Apply,
            "claim_pending",
            "claim_pending: another claim for the holder is in the pool",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_state::Refusal as Verdict;

    /// A signature the verifier could not judge says nothing of who sent the transaction, at
    /// either stage; one it judged and refused does, as far as the caller is certain of the keys.
    #[test]
    fn a_signature_that_was_not_judged_is_held_against_nobody() {
        for stage in [SignatureStage::Witness, SignatureStage::Embedded] {
            let refusal = of_error(&TxError::Unjudged, Some((stage, true)));
            assert_eq!(refusal.code, PoolCode::Retry);
            assert!(!refusal.attributable);
        }
        let bad_offer = TxError::from(Verdict::OfferInvalidSignature);
        for certain in [false, true] {
            let refusal = of_error(&bad_offer, Some((SignatureStage::Embedded, certain)));
            assert_eq!(refusal.code, PoolCode::BadProof);
            assert_eq!(refusal.attributable, certain);
        }
    }
}
