//! The name operations: `NAME_REGISTER` and `NAME_CLAIM` (group ID2-D owns this directory).
//!
//! The effects of the two operations are written against [`NameStore`], the three changes they make
//! to the records, so that the same code runs on the [`Ledger`] (journaled, in a node) and on bare
//! records (in the property tests).

use heartwood_primitives::{Address, Name};
use heartwood_state::accounts::Account;
use heartwood_state::{Ledger, StateError};

pub mod claim;
pub mod register;

/// What the name operations change: accounts' fields other than balances, and the registry.
pub trait NameStore {
    /// Change the fields of the account of `address` other than its balances.
    fn modify_account(
        &mut self,
        address: Address,
        change: impl FnOnce(&mut Account) -> Result<(), StateError>,
    ) -> Result<(), StateError>;

    /// Register `name` to `holder` at `height`, in the registry and on the account.
    fn register_name(&mut self, name: Name, holder: Address, height: u32)
    -> Result<(), StateError>;

    /// Move `name` to `new_holder` at `height`, in the registry and on both accounts.
    fn transfer_name(
        &mut self,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError>;
}

impl NameStore for Ledger {
    fn modify_account(
        &mut self,
        address: Address,
        change: impl FnOnce(&mut Account) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        Ledger::modify_account(self, address, change)
    }

    fn register_name(
        &mut self,
        name: Name,
        holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        Ledger::register_name(self, name, holder, height)
    }

    fn transfer_name(
        &mut self,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        Ledger::transfer_name(self, name, new_holder, height)
    }
}
