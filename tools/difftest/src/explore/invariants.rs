//! The invariants I1 to I9 of `ID-PLAN.md`, section 6.4, written against the ledger's records and a
//! small ghost state the explorer keeps beside them. Each check reads the records through the
//! accessors only and recomputes what it needs, so it does not share code with the rules it judges
//! (the state's own `check` functions are run too, under the name SELF, as a second opinion).

use std::collections::{BTreeMap, BTreeSet};

use heartwood_primitives::{Address, AssetId, KeyId};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::names::NameRecord;
use heartwood_state::validators::ValidatorStatus;

use super::world::Ghost;

/// A broken invariant: which, how, and the steps that led to it.
#[derive(Debug, Clone)]
pub struct Violation {
    /// "I1" to "I9", or "SELF" for the state's own checks, or "HARNESS" for an error of the
    /// explorer's own that is not a rule.
    pub invariant: &'static str,
    /// What was found.
    pub detail: String,
    /// The steps from the genesis state.
    pub trace: Vec<String>,
}

/// A checker's finding: the invariant and what was seen.
pub type Finding = (&'static str, String);

fn found<T>(invariant: &'static str, detail: impl Into<String>) -> Result<T, Finding> {
    Err((invariant, detail.into()))
}

/// I1: a name has at most one holder, and an account holds at most one name.
pub fn i1_names(ledger: &Ledger) -> Result<(), Finding> {
    let mut held: BTreeMap<Address, usize> = BTreeMap::new();
    for (name, record) in ledger.names().iter() {
        *held.entry(record.holder).or_default() += 1;
        match ledger.account(&record.holder).and_then(|a| a.name()) {
            Some(own) if own == name => {}
            other => {
                return found(
                    "I1",
                    format!(
                        "the registry says {name:?} is held by an account that holds {other:?}"
                    ),
                );
            }
        }
    }
    if let Some((holder, count)) = held.iter().find(|(_, count)| **count > 1) {
        return found("I1", format!("{holder:?} holds {count} names"));
    }
    for (address, account) in ledger.accounts().iter() {
        if let Some(name) = account.name() {
            match ledger.names().get(name) {
                Some(record) if record.holder == *address => {}
                other => {
                    return found(
                        "I1",
                        format!("an account holds {name:?} but the registry has {other:?}"),
                    );
                }
            }
        }
    }
    Ok(())
}

/// I2: no active or temporarily resigned validator holds a vote.
pub fn i2_validators_do_not_vote(ledger: &Ledger) -> Result<(), Finding> {
    for record in ledger.validators().iter() {
        let live = matches!(
            record.status,
            ValidatorStatus::Active | ValidatorStatus::ResignedTemporarily
        );
        if live
            && ledger
                .account(&record.account)
                .is_some_and(|a| a.vote().is_some())
        {
            return found(
                "I2",
                format!("{:?} is {:?} and holds a vote", record.name, record.status),
            );
        }
    }
    Ok(())
}

/// I3: the name of an account that is or ever was a validator never changes holder. `ever` is the
/// ghost's record of every (name, account) a validator record carried.
pub fn i3_validator_names(
    ledger: &Ledger,
    ever: &BTreeMap<heartwood_primitives::Name, Address>,
) -> Result<(), Finding> {
    for (name, account) in ever {
        match ledger.names().get(name) {
            Some(record) if record.holder == *account => {}
            other => {
                return found(
                    "I3",
                    format!("the name {name:?} of validator {account:?} is now {other:?}"),
                );
            }
        }
    }
    Ok(())
}

/// I8: conservation after the block: `hosted = issued - burned`, and the balances sum to `hosted`
/// (computed here from the accounts).
pub fn i8_conservation(ledger: &Ledger, height: u32) -> Result<(), Finding> {
    let mut sum: u128 = 0;
    for (_, account) in ledger.accounts().iter() {
        sum = sum
            .checked_add(account.balance(AssetId::ROOT).units())
            .ok_or(("I8", "the balances overflow".to_string()))?;
    }
    let Some(counters) = ledger.supply().get(&AssetId::ROOT) else {
        return found("I8", "ROOT is not registered");
    };
    let expected = counters.issued.units().checked_sub(counters.burned.units());
    if expected != Some(sum) {
        return found(
            "I8",
            format!(
                "at height {height}: balances {sum}, issued {} burned {}",
                counters.issued.units(),
                counters.burned.units()
            ),
        );
    }
    if counters.hosted.units() != sum {
        return found(
            "I8",
            format!("hosted {} but balances {sum}", counters.hosted.units()),
        );
    }
    Ok(())
}

/// I9 (index half): every key has the memberships the records call for, and no membership the
/// records forbid (`operations.md` section 6, `state.md` Key index).
pub fn i9_key_index(ledger: &Ledger) -> Result<(), Finding> {
    let index = ledger.key_index();
    let has = |key: &KeyId, role: MembershipRole, holder: &Address| {
        index
            .memberships(key)
            .is_some_and(|set| set.contains(&Membership::new(role, *holder)))
    };
    for (address, account) in ledger.accounts().iter() {
        let wanted: Vec<(KeyId, MembershipRole)> = match account.auth() {
            AuthRecord::None => vec![],
            AuthRecord::Key(k) => vec![(k.key_id(), MembershipRole::Account)],
            AuthRecord::KeyAndSecond { account, second } => vec![
                (account.key_id(), MembershipRole::Account),
                (second.key_id(), MembershipRole::Second),
            ],
            AuthRecord::Multisig { members, .. } => members
                .iter()
                .map(|m| (m.key_id(), MembershipRole::Member))
                .collect(),
        };
        for (key, role) in wanted {
            if !has(&key, role, address) {
                return found(
                    "I9",
                    format!("{address:?} has {role:?} key {key:?} without its entry"),
                );
            }
        }
    }
    for record in ledger.validators().iter() {
        let account = &record.account;
        let mut wanted = vec![
            (record.keys.consensus.key_id(), MembershipRole::Consensus),
            (record.keys.node.key_id(), MembershipRole::Node),
        ];
        if let Some((pending, _)) = &record.keys.pending_consensus {
            wanted.push((pending.key_id(), MembershipRole::Consensus));
        }
        for (key, role) in wanted {
            if !has(&key, role, account) {
                return found(
                    "I9",
                    format!("validator {account:?} has {role:?} key {key:?} without its entry"),
                );
            }
        }
    }
    for (key, set) in index.iter() {
        let server = set.iter().any(|m| m.role.is_server());
        let account_side = set.iter().any(|m| m.role.is_account_side());
        if server && account_side {
            return found(
                "I9",
                format!("key {key:?} is a server key and an account-side key: {set:?}"),
            );
        }
        let consensus = set
            .iter()
            .filter(|m| m.role == MembershipRole::Consensus)
            .count();
        if consensus > 0 && set.len() != 1 {
            return found("I9", format!("consensus key {key:?} is shared: {set:?}"));
        }
        let owners: BTreeSet<&Address> = set
            .iter()
            .filter(|m| {
                matches!(
                    m.role,
                    MembershipRole::Account | MembershipRole::Second | MembershipRole::Proven
                )
            })
            .map(|m| &m.holder)
            .collect();
        if owners.len() > 1 {
            return found(
                "I9",
                format!("key {key:?} belongs to {} accounts: {set:?}", owners.len()),
            );
        }
        for m in set {
            let current = match m.role {
                MembershipRole::Account => {
                    ledger
                        .account(&m.holder)
                        .and_then(|a| a.auth().account_key().map(|k| k.key_id()))
                        == Some(*key)
                }
                MembershipRole::Second => {
                    ledger
                        .account(&m.holder)
                        .and_then(|a| a.auth().second_key().map(|k| k.key_id()))
                        == Some(*key)
                }
                MembershipRole::Member => ledger.account(&m.holder).is_some_and(|a| {
                    matches!(a.auth(), AuthRecord::Multisig { members, .. }
                        if members.iter().any(|k| k.key_id() == *key))
                }),
                MembershipRole::Consensus | MembershipRole::Node => {
                    ledger.validators().get(&m.holder).is_some()
                }
                MembershipRole::Proven => true,
            };
            if !current {
                return found(
                    "I9",
                    format!("key {key:?} keeps {m:?} that no record supports"),
                );
            }
        }
    }
    Ok(())
}

/// I9 (pending half): a pending consensus key is the active key from exactly its due height, not
/// before and not after. The ghost holds each update with the due height it computed by its own
/// formula. Returns the ghost entries that have come due and been seen enacted.
pub fn i9_pending(ledger: &Ledger, ghost: &Ghost, height: u32) -> Result<Vec<usize>, Finding> {
    let mut done = Vec::new();
    for (position, p) in ghost.pending.iter().enumerate() {
        let Some(record) = ledger.validators().get(&p.account) else {
            return found(
                "I9",
                format!("the validator {:?} with a pending key is gone", p.account),
            );
        };
        if height < p.due {
            let pending = record
                .keys
                .pending_consensus
                .as_ref()
                .map(|(k, _)| k.key_id());
            if pending != Some(p.key) || record.keys.consensus.key_id() == p.key {
                return found(
                    "I9",
                    format!(
                        "at height {height} the key carried at {} is due at {}: pending {:?}, active {:?}",
                        p.carried,
                        p.due,
                        pending,
                        record.keys.consensus.key_id()
                    ),
                );
            }
        } else {
            if record.keys.consensus.key_id() != p.key || record.keys.pending_consensus.is_some() {
                return found(
                    "I9",
                    format!(
                        "at height {height} the key carried at {} should be active since {}: active {:?}, pending {:?}",
                        p.carried,
                        p.due,
                        record.keys.consensus.key_id(),
                        record
                            .keys
                            .pending_consensus
                            .as_ref()
                            .map(|(k, _)| k.key_id())
                    ),
                );
            }
            done.push(position);
        }
    }
    Ok(done)
}

/// I9's own expectation of the height from which the state shows a key carried in block `carried`
/// as active: the last block of the round before the round that enacts it. A round start is made by
/// the block that ends the round before, so the state after that block already has the key. The
/// enacting round is the next one, or the one after it when the block is the last of its round.
pub fn due_height(carried: u32, round_blocks: u32) -> u32 {
    let round = carried.div_ceil(round_blocks);
    let enacting = if carried == round * round_blocks {
        round + 2
    } else {
        round + 1
    };
    (enacting - 1) * round_blocks
}

/// I4: a claim succeeds only into an account whose nonce was 0, which then has nonce 1.
pub fn i4_claim(claimant_before: u64, claimant_after: u64) -> Result<(), Finding> {
    if claimant_before != 0 || claimant_after != 1 {
        return found(
            "I4",
            format!("a claim went through with nonce {claimant_before} -> {claimant_after}"),
        );
    }
    Ok(())
}

/// I7: a successful claim raises the transfer count by one and sets the last claim height.
pub fn i7_claim_record(
    before: Option<&NameRecord>,
    after: Option<&NameRecord>,
    height: u32,
    claimant: &Address,
) -> Result<(), Finding> {
    let (Some(before), Some(after)) = (before, after) else {
        return found("I7", "a claimed name has no record before or after");
    };
    if after.transfer_count != before.transfer_count.wrapping_add(1)
        || after.last_claim_at != height
        || after.holder != *claimant
    {
        return found(
            "I7",
            format!("record {before:?} became {after:?} at height {height}"),
        );
    }
    Ok(())
}

/// I5: an authorization succeeds at most once, and never after any other transaction of its
/// holder: at the claim the holder's nonce is the one it signed, and it was not used before.
pub fn i5_authorization(
    signed_nonce: u64,
    holder_nonce_now: u64,
    used_before: bool,
) -> Result<(), Finding> {
    if used_before {
        return found("I5", "an authorization that was used succeeded again");
    }
    if signed_nonce != holder_nonce_now {
        return found(
            "I5",
            format!(
                "an authorization signed at nonce {signed_nonce} succeeded at nonce {holder_nonce_now}"
            ),
        );
    }
    Ok(())
}

/// The state's own checks (SELF): accounts, names, validators, the key index against the records.
pub fn state_checks(ledger: &Ledger, active_validators: u8) -> Result<(), Finding> {
    let wrap = |what: &str, e: heartwood_state::StateError| ("SELF", format!("{what}: {e:?}"));
    ledger.accounts().check().map_err(|e| wrap("accounts", e))?;
    ledger
        .names()
        .check(ledger.accounts())
        .map_err(|e| wrap("names", e))?;
    ledger
        .validators()
        .check(active_validators)
        .map_err(|e| wrap("validators", e))?;
    ledger
        .key_index()
        .check_validators(ledger.validators())
        .map_err(|e| wrap("key index", e))?;
    ledger
        .supply()
        .check_subtotals()
        .map_err(|e| wrap("subtotals", e))?;
    heartwood_state::supply::check_hosted_matches_balances(ledger.accounts(), ledger.supply())
        .map_err(|e| wrap("hosted", e))
}
