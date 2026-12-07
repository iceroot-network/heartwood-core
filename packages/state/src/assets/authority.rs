//! The transitions of an asset's authority (`docs/spec/assets.md` section 11): a proposal of a new
//! holder, its acceptance, its cancellation and the renouncement.
//!
//! Every transition is a pure function of the slot and the sender: it checks first, in the order
//! the specification gives (the slot is `held`, then who holds or is proposed), and changes the slot
//! only when every check has passed. A slot that is `protocol` answers `asset_has_no_authority` and
//! one that is `renounced` answers `authority_renounced`, before any account is compared.

use heartwood_primitives::Address;

use super::record::AuthoritySlot;
use super::refusal::AssetRefusal;
use crate::errors::StateError;

/// The holder and the pending holder of `slot`, when it is held; the slot's own refusal otherwise.
fn held(slot: &AuthoritySlot) -> Result<(Address, Option<Address>), AssetRefusal> {
    match slot {
        AuthoritySlot::Protocol => Err(AssetRefusal::AssetHasNoAuthority),
        AuthoritySlot::Renounced => Err(AssetRefusal::AuthorityRenounced),
        AuthoritySlot::Held { holder, pending } => Ok((*holder, *pending)),
    }
}

/// `held`, with `by` required to be the holder.
fn held_by(slot: &AuthoritySlot, by: &Address) -> Result<Option<Address>, AssetRefusal> {
    let (holder, pending) = held(slot)?;
    if holder == *by {
        Ok(pending)
    } else {
        Err(AssetRefusal::NotAuthorityHolder)
    }
}

/// The holder `by` of `slot` proposes `new_holder` as the next holder, replacing any proposal.
pub fn propose_holder(
    slot: &mut AuthoritySlot,
    by: &Address,
    new_holder: Address,
) -> Result<(), StateError> {
    held_by(slot, by)?;
    if new_holder == *by {
        return Err(AssetRefusal::ProposalToHolder.into());
    }
    *slot = AuthoritySlot::Held {
        holder: *by,
        pending: Some(new_holder),
    };
    Ok(())
}

/// The proposed holder `by` takes the role.
pub fn accept_holder(slot: &mut AuthoritySlot, by: &Address) -> Result<(), StateError> {
    let (_, pending) = held(slot)?;
    if pending != Some(*by) {
        return Err(AssetRefusal::NotPendingHolder.into());
    }
    *slot = AuthoritySlot::Held {
        holder: *by,
        pending: None,
    };
    Ok(())
}

/// The holder `by` withdraws its proposal.
pub fn cancel_proposal(slot: &mut AuthoritySlot, by: &Address) -> Result<(), StateError> {
    if held_by(slot, by)?.is_none() {
        return Err(AssetRefusal::NoPendingProposal.into());
    }
    *slot = AuthoritySlot::Held {
        holder: *by,
        pending: None,
    };
    Ok(())
}

/// The holder `by` gives the role up for good; a pending proposal is dropped.
pub fn renounce_authority(slot: &mut AuthoritySlot, by: &Address) -> Result<(), StateError> {
    held_by(slot, by)?;
    *slot = AuthoritySlot::Renounced;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn account(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    /// One operation of the four, by one of three accounts.
    #[derive(Clone, Copy)]
    enum Op {
        Propose(u8, u8),
        Accept(u8),
        Cancel(u8),
        Renounce(u8),
    }

    fn run(slot: &mut AuthoritySlot, op: Op) -> Result<(), StateError> {
        match op {
            Op::Propose(by, to) => propose_holder(slot, &account(by), account(to)),
            Op::Accept(by) => accept_holder(slot, &account(by)),
            Op::Cancel(by) => cancel_proposal(slot, &account(by)),
            Op::Renounce(by) => renounce_authority(slot, &account(by)),
        }
    }

    fn operations() -> Vec<Op> {
        let ids = [1_u8, 2, 3];
        let mut all = Vec::new();
        for by in ids {
            all.push(Op::Accept(by));
            all.push(Op::Cancel(by));
            all.push(Op::Renounce(by));
            for to in ids {
                all.push(Op::Propose(by, to));
            }
        }
        all
    }

    fn key(slot: &AuthoritySlot) -> (u8, u8, u8) {
        match slot {
            AuthoritySlot::Protocol => (0, 0, 0),
            AuthoritySlot::Renounced => (2, 0, 0),
            AuthoritySlot::Held { holder, pending } => (
                1,
                holder.as_bytes()[0],
                pending.map_or(0, |pending| pending.as_bytes()[0]),
            ),
        }
    }

    /// Breadth first from the creation's slot over every operation of three accounts: ten slot
    /// states are reachable, every transition either refuses with the code its checks give and
    /// changes nothing, or lands in a reachable state, and a renounced slot is final.
    #[test]
    fn the_authority_search_reaches_ten_states_and_renounced_is_final() {
        let start = AuthoritySlot::Held {
            holder: account(1),
            pending: None,
        };
        let mut seen = BTreeSet::from([key(&start)]);
        let mut frontier = vec![start];
        let mut transitions = 0_usize;
        while let Some(slot) = frontier.pop() {
            for op in operations() {
                let mut next = slot;
                transitions += 1;
                match run(&mut next, op) {
                    Ok(()) => {
                        if matches!(slot, AuthoritySlot::Renounced) {
                            panic!("a renounced slot changed");
                        }
                        if seen.insert(key(&next)) {
                            frontier.push(next);
                        }
                    }
                    Err(error) => {
                        assert_eq!(next, slot, "a refusal changes nothing");
                        let code = error.code().expect("a refusal has a code");
                        if matches!(slot, AuthoritySlot::Renounced) {
                            assert_eq!(code, "authority_renounced");
                        }
                    }
                }
            }
        }
        assert_eq!(seen.len(), 10);
        assert_eq!(transitions, 10 * 18);
        println!("L1-P authority_search states=10 exhaustive");
    }

    #[test]
    fn each_refusal_has_its_code_and_the_slot_checks_come_before_the_accounts() {
        let code = |result: Result<(), StateError>| result.unwrap_err().code().unwrap();
        let mut protocol = AuthoritySlot::Protocol;
        assert_eq!(
            code(propose_holder(&mut protocol, &account(1), account(2))),
            "asset_has_no_authority"
        );
        assert_eq!(
            code(accept_holder(&mut protocol, &account(1))),
            "asset_has_no_authority"
        );
        let mut renounced = AuthoritySlot::Renounced;
        assert_eq!(
            code(cancel_proposal(&mut renounced, &account(1))),
            "authority_renounced"
        );
        let mut slot = AuthoritySlot::Held {
            holder: account(1),
            pending: None,
        };
        assert_eq!(
            code(propose_holder(&mut slot, &account(2), account(3))),
            "not_authority_holder"
        );
        assert_eq!(
            code(propose_holder(&mut slot, &account(1), account(1))),
            "proposal_to_holder"
        );
        assert_eq!(
            code(cancel_proposal(&mut slot, &account(1))),
            "no_pending_proposal"
        );
        assert_eq!(
            code(accept_holder(&mut slot, &account(2))),
            "not_pending_holder"
        );
        propose_holder(&mut slot, &account(1), account(2)).expect("a proposal");
        propose_holder(&mut slot, &account(1), account(3)).expect("a proposal replaces it");
        assert_eq!(
            code(accept_holder(&mut slot, &account(2))),
            "not_pending_holder"
        );
        accept_holder(&mut slot, &account(3)).expect("accepted");
        assert_eq!(
            slot,
            AuthoritySlot::Held {
                holder: account(3),
                pending: None
            }
        );
        renounce_authority(&mut slot, &account(3)).expect("renounced");
        assert_eq!(slot, AuthoritySlot::Renounced);
    }
}
