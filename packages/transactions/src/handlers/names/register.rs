//! 7.11 `NAME_REGISTER` (4 / 0): the rule (group ID2-D), `docs/spec/operations.md` section 7.11.
//!
//! NR-1 the sender holds no name (`already_has_name`). NR-2 the name follows `names.md`
//! (`name_forbidden_substring`, `name_reserved`, `name_banned`, `name_taken`). Surcharge 125 ROOT
//! is in the fee floor. Effects: the sender holds the name and a name record is created with the
//! block's height as the registration height.
//!
//! The body's syntax (1 to 20 letters `a` to `z`, `bad_name`) belongs to the decoder in
//! `heartwood-crypto`; a body that reaches this rule has passed it.

use heartwood_crypto::validation::names::NameRules;
use heartwood_primitives::{Address, Name};
use heartwood_state::accounts::Account;
use heartwood_state::names::{NameRegistry, name_rules};
use heartwood_state::{Ledger, Refusal, StateError};

use super::NameStore;
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `NAME_REGISTER`.
#[derive(Debug, Clone, Copy)]
pub struct NameRegisterRule;

impl OperationRule for NameRegisterRule {
    type Body = String;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &String) -> Result<(), TxError> {
        // NR-1 first: a sender that holds a name is refused whatever the lists say.
        check_holds_no_name(ledger.account(&env.sender))?;
        let rules = name_rules(env.ctx.params)?;
        check_name_rules(ledger.names(), body, &rules, env.ctx.in_genesis())
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &String) -> Result<(), TxError> {
        register_effects(ledger, env.sender, env.ctx.height, body)
    }
}

/// The state rules NR-1 and NR-2, in that order, for `name` offered from `account`
/// (`None` while it does not exist). `in_genesis` lifts the substring rule (`names.md`, section
/// 5). A pure function of the records, so it is tested without a ledger.
pub fn check_register(
    account: Option<&Account>,
    names: &NameRegistry,
    name: &str,
    rules: &NameRules,
    in_genesis: bool,
) -> Result<(), TxError> {
    check_holds_no_name(account)?;
    check_name_rules(names, name, rules, in_genesis)
}

/// NR-1: the sender (`None` while its account does not exist) holds no name.
pub fn check_holds_no_name(account: Option<&Account>) -> Result<(), TxError> {
    if account.is_some_and(|account| account.name().is_some()) {
        return Err(Refusal::AlreadyHasName.into());
    }
    Ok(())
}

/// NR-2: the name follows `names.md`, in its order: no forbidden substring (lifted when
/// `in_genesis`), not reserved, no banned word, not held.
pub fn check_name_rules(
    names: &NameRegistry,
    name: &str,
    rules: &NameRules,
    in_genesis: bool,
) -> Result<(), TxError> {
    names.check_new_name(&well_formed(name)?, rules, in_genesis)?;
    Ok(())
}

/// The effects: `sender` holds `name`, and a record is created with `height` as the registration
/// height.
pub fn register_effects<S: NameStore>(
    store: &mut S,
    sender: Address,
    height: u32,
    name: &str,
) -> Result<(), TxError> {
    store.register_name(well_formed(name)?, sender, height)?;
    Ok(())
}

/// The body as a name. A body the decoder accepted is one; anything else is a caller that skipped
/// the decoder.
pub(crate) fn well_formed(text: &str) -> Result<Name, TxError> {
    Name::new(text).map_err(|_| StateError::Invariant("a name body is not well formed").into())
}
