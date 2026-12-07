//! 7.7 `VOTE` (2 / 2) and `votes.md`: the rule (group ID2-C), `docs/spec/operations.md` section 7.7.
//!
//! VO-1 the sender is not a validator account, a registered validator that has not resigned
//! permanently (`validator_cannot_vote`). VO-2 a withdrawal needs a vote (`no_vote_to_withdraw`).
//! VO-3 a vote differs from the current one (`vote_unchanged`). VO-4 every name belongs to a
//! registered validator whatever its status (`unknown_validator`). Effects: the vote is replaced
//! (removed when empty); the incremental weights follow through the ledger's account hook. Nothing
//! is locked.
//!
//! The body's layout rules (the count, the names, the basis points, the order, the size and the
//! sum) belong to the decoder in `heartwood-crypto`; a body that reaches this rule has passed them.

use heartwood_crypto::transactions::types::{Vote, VoteEntry as BodyEntry};
use heartwood_primitives::{Address, Name};
use heartwood_state::accounts::vote_weights::is_validator_account;
use heartwood_state::accounts::{Account, VoteEntry};
use heartwood_state::names::NameRegistry;
use heartwood_state::validators::ValidatorSet;
use heartwood_state::{Ledger, Refusal, StateError};

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `Vote`.
#[derive(Debug, Clone, Copy)]
pub struct VoteRule;

impl OperationRule for VoteRule {
    type Body = Vote;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &Vote) -> Result<(), TxError> {
        check_vote(
            ledger.account(&env.sender),
            &env.sender,
            ledger.validators(),
            ledger.names(),
            &body.entries,
        )
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &Vote) -> Result<(), TxError> {
        let vote = stored_vote(&body.entries)?;
        // The ledger keeps the name index and the incremental vote weights in step with the change.
        ledger.modify_account(env.sender, |account| {
            account.set_vote(vote);
            Ok(())
        })?;
        Ok(())
    }
}

/// The state rules VO-1 to VO-4, in that order, for a vote of `entries` (empty: a withdrawal) sent
/// by `sender`, whose account is `account` (`None` while it does not exist).
pub fn check_vote(
    account: Option<&Account>,
    sender: &Address,
    validators: &ValidatorSet,
    names: &NameRegistry,
    entries: &[BodyEntry],
) -> Result<(), TxError> {
    // VO-1: a validator account cannot vote; a permanent resignation ends the restriction.
    if is_validator_account(validators, sender) {
        return Err(Refusal::ValidatorCannotVote.into());
    }
    let current = account.and_then(Account::vote);
    if entries.is_empty() {
        // VO-2.
        if current.is_none() {
            return Err(Refusal::NoVoteToWithdraw.into());
        }
        return Ok(());
    }
    // VO-3.
    if current.is_some_and(|vote| same_vote(vote, entries)) {
        return Err(Refusal::VoteUnchanged.into());
    }
    // VO-4: the name is registered and its holder is a validator, whatever the status. A name that
    // is not even well formed cannot be registered.
    for entry in entries {
        let registered = Name::new(&entry.name)
            .ok()
            .and_then(|name| names.get(&name))
            .is_some_and(|record| validators.get(&record.holder).is_some());
        if !registered {
            return Err(Refusal::UnknownValidator.into());
        }
    }
    Ok(())
}

/// Whether the stored vote is the body's entries, entry for entry.
fn same_vote(stored: &[VoteEntry], entries: &[BodyEntry]) -> bool {
    stored.len() == entries.len()
        && stored.iter().zip(entries).all(|(have, want)| {
            have.validator.as_str() == want.name && have.basis_points == want.basis_points
        })
}

/// The vote as the account stores it: `None` for a withdrawal. A name that is not well formed
/// cannot come from a decoded body, so it is an invariant error here.
fn stored_vote(entries: &[BodyEntry]) -> Result<Option<Vec<VoteEntry>>, TxError> {
    if entries.is_empty() {
        return Ok(None);
    }
    let stored = entries
        .iter()
        .map(|entry| {
            Ok(VoteEntry {
                validator: Name::new(&entry.name)
                    .map_err(|_| StateError::Invariant("a vote names a malformed validator"))?,
                basis_points: entry.basis_points,
            })
        })
        .collect::<Result<Vec<_>, StateError>>()?;
    Ok(Some(stored))
}
