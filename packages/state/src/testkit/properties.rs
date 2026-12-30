//! Properties of the state's records over small random states: an undo log restores the exact
//! prior digest and ledger, whatever
//! mix of changes and nested scopes it saw, and the state read back from its stored records equals
//! the state in memory, record for record.
//!
//! The changes here are made by hand on the ledger's parts, each capturing its before-image the way
//! the ledger's own methods do; the rules' own changes are the transactions crate's to test.

use crate::persist::StoreForms;
use std::collections::BTreeSet;

use heartwood_primitives::{Address, Amount, AssetId, KeyId};

use super::{Parts, Rng, example_key, random_parts};
use crate::accounts::{Account, AuthRecord};
use crate::digest;
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::names::NameRecord;
use crate::persist::{self, PersistError};
use crate::round_state::RoundState;
use crate::supply::{SupplyCounters, SupplyLedger};
use crate::undo::{BlockUndo, UndoLog};

/// The scopes of a transaction, a block: a stack of logs, closed into their parent like the
/// ledger's.
#[derive(Default)]
struct Scopes {
    stack: Vec<UndoLog>,
}

impl Scopes {
    fn begin(&mut self) {
        self.stack.push(UndoLog::new());
    }

    fn end(&mut self) -> UndoLog {
        let closed = self.stack.pop().unwrap_or_default();
        if let Some(parent) = self.stack.last_mut() {
            parent.absorb(&closed);
        }
        closed
    }

    fn top(&mut self) -> Option<&mut UndoLog> {
        self.stack.last_mut()
    }
}

/// Change the account of `address` with `change` as the ledger would: capture, hook, write.
fn touch_account(
    ledger: &mut Ledger,
    scopes: &mut Scopes,
    address: Address,
    change: impl FnOnce(&mut Account),
) {
    if let Some(log) = scopes.top() {
        log.capture_account(ledger.accounts(), &address);
    }
    let parts = ledger.parts_mut();
    let before = parts.accounts.get(&address).cloned();
    let mut after = before.clone().unwrap_or_else(|| Account::empty(address));
    change(&mut after);
    if after.exists() {
        parts
            .vote_weights
            .account_changed(before.as_ref(), Some(&after))
            .expect("hook");
        parts.accounts.put(after).expect("put");
    } else {
        parts
            .vote_weights
            .account_changed(before.as_ref(), None)
            .expect("hook");
        parts.accounts.remove(&address).expect("remove");
    }
}

fn edit_supply(ledger: &mut Ledger, scopes: &mut Scopes, change: impl FnOnce(&mut SupplyCounters)) {
    if let Some(log) = scopes.top() {
        log.capture_supply(ledger.supply(), &AssetId::ROOT);
    }
    let parts = ledger.parts_mut();
    let mut counters: std::collections::BTreeMap<AssetId, SupplyCounters> = parts
        .supply
        .iter()
        .map(|(asset, counters)| (*asset, *counters))
        .collect();
    change(counters.get_mut(&AssetId::ROOT).expect("ROOT"));
    *parts.supply = SupplyLedger::from_counters(counters).expect("counters");
}

fn pick_account(ledger: &Ledger, rng: &mut Rng) -> Option<Address> {
    let all: Vec<Address> = ledger
        .accounts()
        .iter()
        .map(|(address, _)| *address)
        .collect();
    (!all.is_empty()).then(|| all[rng.index(all.len())])
}

/// One random change of the ledger inside the innermost scope.
fn random_change(ledger: &mut Ledger, scopes: &mut Scopes, rng: &mut Rng) {
    match rng.below(11) {
        0 => {
            // A credit, to an account that may not exist yet.
            let target = if rng.chance(30) {
                rng.address()
            } else {
                pick_account(ledger, rng).unwrap_or_else(|| rng.address())
            };
            let amount = Amount::new(u128::from(rng.below(1 << 40)) + 1);
            touch_account(ledger, scopes, target, |account| {
                account.credit(AssetId::ROOT, amount).expect("credit");
            });
            edit_supply(ledger, scopes, |counters| {
                counters.hosted = counters.hosted.checked_add(amount).expect("hosted");
                counters.issued = counters.issued.checked_add(amount).expect("issued");
            });
        }
        1 => {
            // A debit of what the account holds, or part of it.
            if let Some(target) = pick_account(ledger, rng) {
                let held = ledger
                    .account(&target)
                    .map_or(Amount::ZERO, |a| a.balance(AssetId::ROOT));
                if held != Amount::ZERO {
                    let part = Amount::new(held.units() / u128::from(1 + rng.below(3)));
                    touch_account(ledger, scopes, target, |account| {
                        account.debit(AssetId::ROOT, part).expect("debit");
                    });
                    edit_supply(ledger, scopes, |counters| {
                        counters.hosted = counters.hosted.checked_sub(part).expect("hosted");
                        counters.burned = counters.burned.checked_add(part).expect("burned");
                    });
                }
            }
        }
        2 => {
            if let Some(target) = pick_account(ledger, rng) {
                touch_account(ledger, scopes, target, |account| {
                    account.set_nonce(account.nonce().wrapping_add(1 + rng.below(3)));
                });
            }
        }
        3 => {
            // A vote, or its withdrawal.
            let names: Vec<_> = ledger
                .validators()
                .iter()
                .map(|record| record.name.clone())
                .collect();
            if let (Some(target), false) = (pick_account(ledger, rng), names.is_empty())
                && !ledger.account(&target).is_some_and(Account::ever_validator)
            {
                let vote = rng.chance(70).then(|| {
                    let chosen: BTreeSet<_> = (0..1 + rng.index(2))
                        .map(|_| names[rng.index(names.len())].clone())
                        .collect();
                    super::random_vote(rng, &chosen)
                });
                touch_account(ledger, scopes, target, |account| account.set_vote(vote));
            }
        }
        4 => {
            // A name registration for an account without a name.
            let candidates: Vec<Address> = ledger
                .accounts()
                .iter()
                .filter(|(_, a)| a.name().is_none())
                .map(|(address, _)| *address)
                .collect();
            if !candidates.is_empty() {
                let holder = candidates[rng.index(candidates.len())];
                let name = rng.name();
                if ledger.names().get(&name).is_none() {
                    if let Some(log) = scopes.top() {
                        log.capture_name(ledger.names(), &name);
                    }
                    ledger.parts_mut().names.set(
                        name.clone(),
                        Some(NameRecord {
                            holder,
                            registered_at: 5,
                            transfer_count: 0,
                            last_claim_at: 0,
                        }),
                    );
                    touch_account(ledger, scopes, holder, |account| {
                        account.set_name(Some(name))
                    });
                }
            }
        }
        5 => {
            // A name moves from its holder to an account without a name.
            let movable: Vec<_> = ledger
                .names()
                .iter()
                .filter(|(_, record)| {
                    !ledger
                        .account(&record.holder)
                        .is_some_and(Account::ever_validator)
                })
                .map(|(name, record)| (name.clone(), record.clone()))
                .collect();
            let receivers: Vec<Address> = ledger
                .accounts()
                .iter()
                .filter(|(_, a)| a.name().is_none() && !a.ever_validator())
                .map(|(address, _)| *address)
                .collect();
            if !movable.is_empty() && !receivers.is_empty() {
                let (name, record) = movable[rng.index(movable.len())].clone();
                let receiver = receivers[rng.index(receivers.len())];
                if let Some(log) = scopes.top() {
                    log.capture_name(ledger.names(), &name);
                }
                ledger.parts_mut().names.set(
                    name.clone(),
                    Some(NameRecord {
                        holder: receiver,
                        transfer_count: record.transfer_count + 1,
                        ..record.clone()
                    }),
                );
                touch_account(ledger, scopes, record.holder, |account| {
                    account.set_name(None)
                });
                touch_account(ledger, scopes, receiver, |account| {
                    account.set_name(Some(name))
                });
            }
        }
        6 => {
            // A validator's counters, status or pending key.
            let accounts: Vec<Address> = ledger
                .validators()
                .iter()
                .map(|record| record.account)
                .collect();
            if !accounts.is_empty() {
                let account = accounts[rng.index(accounts.len())];
                if let Some(log) = scopes.top() {
                    log.capture_validator(ledger.validators(), &account);
                }
                let mut record = ledger.validators().get(&account).cloned().expect("record");
                record.production.produced += 1;
                record.production.forged_fees =
                    Amount::new(record.production.forged_fees.units() / 2 + 7);
                record.production.last_block = Some(rng.bytes32());
                if rng.chance(50) {
                    let key = example_key(&format!("pending-{}", rng.next()));
                    let kid = key.key_id();
                    if let Some(log) = scopes.top() {
                        log.capture_key(ledger.key_index(), &kid);
                    }
                    ledger.parts_mut().key_index.add(
                        kid,
                        Membership {
                            role: MembershipRole::Consensus,
                            holder: account,
                        },
                    );
                    record.keys.pending_consensus =
                        Some((crate::validators::KeyRecord { key, since: 9 }, 12));
                } else {
                    record.keys.pending_consensus = None;
                }
                ledger.parts_mut().validators.put(record);
            }
        }
        7 => {
            // A membership added to, or removed from, some key.
            let kids: Vec<KeyId> = ledger.key_index().iter().map(|(kid, _)| *kid).collect();
            let kid = if kids.is_empty() || rng.chance(30) {
                KeyId(rng.bytes32())
            } else {
                kids[rng.index(kids.len())]
            };
            let holder = pick_account(ledger, rng).unwrap_or_else(|| rng.address());
            if let Some(log) = scopes.top() {
                log.capture_key(ledger.key_index(), &kid);
            }
            let membership = Membership {
                role: MembershipRole::Proven,
                holder,
            };
            let parts = ledger.parts_mut();
            if rng.chance(40) {
                parts.key_index.remove(&kid, &membership);
            } else {
                parts.key_index.add(kid, membership);
            }
        }
        8 => {
            // A new account with a key.
            let key = example_key(&format!("new-{}", rng.next()));
            let address = rng.address();
            if let Some(log) = scopes.top() {
                log.capture_key(ledger.key_index(), &key.key_id());
            }
            ledger.parts_mut().key_index.add(
                key.key_id(),
                Membership {
                    role: MembershipRole::Account,
                    holder: address,
                },
            );
            touch_account(ledger, scopes, address, |account| {
                account.set_auth(AuthRecord::Key(key));
                account.set_nonce(1);
            });
        }
        9 => {
            // An account that loses everything and so stops existing.
            let plain: Vec<Address> = ledger
                .accounts()
                .iter()
                .filter(|(_, a)| a.name().is_none() && !a.ever_validator())
                .map(|(address, _)| *address)
                .collect();
            if !plain.is_empty() {
                let target = plain[rng.index(plain.len())];
                let held = ledger
                    .account(&target)
                    .map_or(Amount::ZERO, |a| a.balance(AssetId::ROOT));
                touch_account(ledger, scopes, target, |account| {
                    if held != Amount::ZERO {
                        account.debit(AssetId::ROOT, held).expect("debit");
                    }
                    account.set_nonce(0);
                    account.set_auth(AuthRecord::None);
                    account.set_vote(None);
                });
                edit_supply(ledger, scopes, |counters| {
                    counters.hosted = counters.hosted.checked_sub(held).expect("hosted");
                    counters.burned = counters.burned.checked_add(held).expect("burned");
                });
            }
        }
        _ => {
            // A second asset balance appears on an account (the extra asset's counters are not
            // touched: only the account record is under test here).
            if let Some(target) = pick_account(ledger, rng) {
                touch_account(ledger, scopes, target, |account| {
                    account.set_nonce(account.nonce().max(1));
                });
            }
        }
    }
}

fn equal_parts(a: &Parts, b: &Parts) {
    assert_eq!(a.ledger, b.ledger);
    let (sa, sb) = (a.state(), b.state());
    assert_eq!(
        digest::csd2(&sa).expect("digest"),
        digest::csd2(&sb).expect("digest")
    );
}

/// P-ID12 at the level of the records: whatever a scope did, restoring its log gives the ledger
/// and the digest it began with.
#[test]
fn p_id12_restoring_a_log_restores_the_exact_digest() {
    for seed in 0..2_000u64 {
        let mut rng = Rng::new(0xA11CE ^ seed);
        let size = rng.index(12);
        let start = random_parts(&mut rng, size);
        let mut now = start.clone();
        let mut scopes = Scopes::default();
        scopes.begin(); // the block
        for _ in 0..(1 + rng.index(6)) {
            scopes.begin(); // a transaction
            let before = now.clone();
            for _ in 0..(1 + rng.index(3)) {
                random_change(&mut now.ledger, &mut scopes, &mut rng);
            }
            let closed = scopes.end();
            if rng.chance(30) {
                // A refused transaction: its scope is restored at once.
                closed.restore(&mut now.ledger).expect("restore");
                equal_parts(&now, &before);
                // The refused transaction's images must not stay in the block's log in a way that
                // breaks the final restore: they hold older-or-equal states, so they are harmless.
            }
        }
        let block = scopes.end();
        block.restore(&mut now.ledger).expect("restore the block");
        equal_parts(&now, &start);
        assert!(block.record_count() <= 1_000);
    }
}

/// The one log a block keeps of its transactions gives back what their logs one by one, from the
/// last, give back; and a record holds each image once.
#[test]
fn the_joined_log_of_several_scopes_restores_like_the_logs_one_by_one() {
    assert!(UndoLog::joined(Vec::new()).is_empty());
    let mut shared = 0_usize;
    for seed in 0..2_000u64 {
        let mut rng = Rng::new(0x0B10C ^ seed);
        let size = rng.index(8);
        let start = random_parts(&mut rng, size);
        let mut now = start.clone();
        let mut scopes = Scopes::default();
        let mut logs = Vec::new();
        for _ in 0..(1 + rng.index(8)) {
            scopes.begin();
            for _ in 0..(1 + rng.index(3)) {
                random_change(&mut now.ledger, &mut scopes, &mut rng);
            }
            logs.push(scopes.end());
        }
        let mut one_by_one = now.clone();
        for log in logs.iter().rev() {
            log.restore(&mut one_by_one.ledger).expect("a log");
        }
        equal_parts(&one_by_one, &start);
        let images: usize = logs.iter().map(UndoLog::record_count).sum();
        let joined = UndoLog::joined(logs);
        assert!(joined.record_count() <= images);
        shared += images - joined.record_count();
        joined.restore(&mut now.ledger).expect("the joined log");
        equal_parts(&now, &start);
    }
    assert!(shared > 1_000, "the scopes touched records in common");
}

#[test]
fn restoring_twice_is_harmless_and_an_empty_log_changes_nothing() {
    let mut rng = Rng::new(7);
    let start = random_parts(&mut rng, 8);
    let mut now = start.clone();
    UndoLog::new().restore(&mut now.ledger).expect("empty");
    equal_parts(&now, &start);
    let mut scopes = Scopes::default();
    scopes.begin();
    for _ in 0..12 {
        random_change(&mut now.ledger, &mut scopes, &mut rng);
    }
    let log = scopes.end();
    assert!(!log.is_empty());
    log.restore(&mut now.ledger).expect("first");
    equal_parts(&now, &start);
    log.restore(&mut now.ledger).expect("second");
    equal_parts(&now, &start);
}

fn assert_records_equal(a: &persist::StateRecords, b: &persist::StateRecords) {
    assert_eq!(a, b);
}

/// P-ID13: the state rebuilt from its records equals the state in memory, and the records of the
/// rebuilt state are the same bytes.
#[test]
fn p_id13_the_state_read_back_from_its_records_equals_the_state_in_memory() {
    for seed in 0..2_000u64 {
        let mut rng = Rng::new(0xB0B ^ seed);
        let size = rng.index(14);
        let state = super::random_state(&mut rng, size);
        let records = persist::export_records(&state).expect("export");
        let imported = persist::import_records(&records, &StoreForms::tally(None)).expect("import");
        assert_eq!(imported, state, "seed {seed}");
        assert_eq!(
            digest::csd2(&imported).expect("digest"),
            digest::csd2(&state).expect("digest")
        );
        assert_records_equal(
            &persist::export_records(&imported).expect("export again"),
            &records,
        );
    }
}

#[test]
fn every_record_decodes_and_encodes_back_to_its_bytes() {
    for seed in 0..300u64 {
        let mut rng = Rng::new(0xCAFE ^ seed);
        let size = 1 + rng.index(10);
        let state = super::random_state(&mut rng, size);
        for (address, bytes) in &persist::export_records(&state).expect("export").accounts {
            let account = persist::decode_account(*address, bytes).expect("decode");
            assert_eq!(&persist::encode_account(&account).expect("encode"), bytes);
        }
        for (account, bytes) in &persist::export_records(&state).expect("export").validators {
            let record = persist::decode_validator(*account, bytes).expect("decode");
            assert_eq!(&persist::encode_validator(&record).expect("encode"), bytes);
        }
    }
}

/// An undo record of a block holds what its transactions, payout and round start touched; stored
/// and read back it restores the same.
#[test]
fn p_id13_a_stored_undo_record_restores_like_the_one_in_memory() {
    for seed in 0..500u64 {
        let mut rng = Rng::new(0xD00D ^ seed);
        let size = 1 + rng.index(10);
        let start = random_parts(&mut rng, size);
        let mut now = start.clone();
        let mut scopes = Scopes::default();
        let mut transactions = Vec::new();
        for _ in 0..(1 + rng.index(4)) {
            scopes.begin();
            for _ in 0..(1 + rng.index(3)) {
                random_change(&mut now.ledger, &mut scopes, &mut rng);
            }
            transactions.push(scopes.end());
        }
        scopes.begin();
        random_change(&mut now.ledger, &mut scopes, &mut rng);
        let payout = scopes.end();
        let undo = BlockUndo {
            transactions,
            payout,
            round_start: rng.chance(40).then(UndoLog::new),
            round: start.round.clone(),
            missed: start.missed.clone(),
            tip: start.tip,
            block: heartwood_crypto::blocks::BlockId::from_bytes(rng.bytes32()),
            tally: None,
            rules: None,
            layers: false,
        };
        let bytes = persist::encode_block_undo(&undo).expect("encode");
        let height = start.tip.height.saturating_add(1);
        let read =
            persist::decode_block_undo(&bytes, height, &StoreForms::tally(None)).expect("decode");
        assert_eq!(read, undo, "seed {seed}");
        assert_eq!(persist::encode_block_undo(&read).expect("encode"), bytes);
        // Reverting from the stored record: payout, then the transactions from the last.
        let mut reverted = now.clone();
        read.payout.restore(&mut reverted.ledger).expect("payout");
        for log in read.transactions.iter().rev() {
            log.restore(&mut reverted.ledger).expect("transaction");
        }
        equal_parts(&reverted, &start);
    }
}

#[test]
fn a_record_of_a_format_this_reader_does_not_know_is_refused() {
    let mut rng = Rng::new(3);
    let state = super::random_state(&mut rng, 4);
    let mut records = persist::export_records(&state).expect("export");
    for bytes in [&mut records.supply, &mut records.round, &mut records.chain] {
        bytes[0] = 9;
    }
    assert_eq!(
        persist::import_records(&records, &StoreForms::tally(None)),
        Err(PersistError::UnknownFormat(9))
    );
}

// ---- the digest sees every field --------------------------------------------------------------

/// A state with every optional field present: a pending consensus key, terms, a last block, a
/// multisig account, a second key, a vote, a name, a retired key, a second asset.
fn rich_parts() -> Parts {
    for seed in 0..10_000u64 {
        let mut rng = Rng::new(seed);
        let parts = random_parts(&mut rng, 12);
        let validators: Vec<_> = parts.ledger.validators().iter().collect();
        let accounts: Vec<_> = parts.ledger.accounts().iter().map(|(_, a)| a).collect();
        let fits = validators
            .iter()
            .any(|v| v.keys.pending_consensus.is_some())
            && validators.iter().any(|v| v.terms.is_some())
            && validators.iter().any(|v| v.production.last_block.is_some())
            && validators
                .iter()
                .any(|v| v.status != crate::validators::ValidatorStatus::Active)
            && accounts.iter().any(|a| a.auth().is_multisig())
            && accounts.iter().any(|a| a.auth().second_key().is_some())
            && accounts.iter().any(|a| a.vote().is_some())
            && parts.ledger.supply().iter().count() == 2
            && parts.round.seated().len() >= 2
            && !parts.missed.is_empty()
            && !parts.round.produced().is_empty();
        if fits {
            return parts;
        }
    }
    panic!("no seed gave a rich state");
}

/// The section a change touches, or a panic when it touches more than one or none.
fn changed_section(before: &Parts, after: &Parts) -> usize {
    let a = digest::csd2(&before.state()).expect("digest");
    let b = digest::csd2(&after.state()).expect("digest");
    let changed: Vec<usize> = (0..8)
        .filter(|i| a.section_hashes[*i] != b.section_hashes[*i])
        .collect();
    assert_eq!(
        changed.len(),
        1,
        "a change must touch exactly one section: {changed:?}"
    );
    assert_ne!(a.height_digest, b.height_digest);
    changed[0]
}

fn with_supply(
    parts: &mut Parts,
    change: impl FnOnce(&mut std::collections::BTreeMap<AssetId, SupplyCounters>),
) {
    let mut counters: std::collections::BTreeMap<AssetId, SupplyCounters> = parts
        .ledger
        .supply()
        .iter()
        .map(|(asset, counters)| (*asset, *counters))
        .collect();
    change(&mut counters);
    *parts.ledger.parts_mut().supply = SupplyLedger::from_counters(counters).expect("counters");
}

fn change_account(
    parts: &mut Parts,
    which: impl Fn(&Account) -> bool,
    change: impl FnOnce(&mut Account),
) {
    let address = *parts
        .ledger
        .accounts()
        .iter()
        .find(|(_, a)| which(a))
        .expect("an account")
        .0;
    let mut account = parts.ledger.account(&address).cloned().expect("account");
    change(&mut account);
    parts.ledger.parts_mut().accounts.put(account).expect("put");
}

fn change_validator(
    parts: &mut Parts,
    which: impl Fn(&crate::validators::ValidatorRecord) -> bool,
    change: impl FnOnce(&mut crate::validators::ValidatorRecord),
) {
    let mut record = parts
        .ledger
        .validators()
        .iter()
        .find(|v| which(v))
        .cloned()
        .expect("a validator");
    change(&mut record);
    parts.ledger.parts_mut().validators.put(record);
}

#[test]
fn every_field_of_the_state_is_in_exactly_one_section_of_the_digest() {
    use crate::validators::{KeyRecord, ValidatorStatus};
    let base = rich_parts();
    type Change = Box<dyn Fn(&mut Parts)>;
    let one = Amount::new(1);
    let cases: Vec<(&str, usize, Change)> = vec![
        ("tip height", 0, Box::new(|p| p.tip.height += 1)),
        (
            "tip id",
            0,
            Box::new(|p| p.tip.id = heartwood_crypto::blocks::BlockId::from_bytes([9; 32])),
        ),
        ("tip timestamp", 0, Box::new(|p| p.tip.timestamp += 1)),
        (
            "ROOT issued",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let c = m.get_mut(&AssetId::ROOT).expect("c");
                    c.issued = c.issued.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT burned",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let c = m.get_mut(&AssetId::ROOT).expect("c");
                    c.burned = c.burned.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT migrated_out",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let c = m.get_mut(&AssetId::ROOT).expect("c");
                    c.migrated_out = c.migrated_out.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT hosted",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let c = m.get_mut(&AssetId::ROOT).expect("c");
                    c.hosted = c.hosted.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT block rewards",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let r = m
                        .get_mut(&AssetId::ROOT)
                        .expect("c")
                        .root
                        .as_mut()
                        .expect("r");
                    r.block_rewards = r.block_rewards.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT burned fees",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let r = m
                        .get_mut(&AssetId::ROOT)
                        .expect("c")
                        .root
                        .as_mut()
                        .expect("r");
                    r.burned_fees = r.burned_fees.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "ROOT donations",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let r = m
                        .get_mut(&AssetId::ROOT)
                        .expect("c")
                        .root
                        .as_mut()
                        .expect("r");
                    r.donations = r.donations.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "another asset's counters",
            1,
            Box::new(move |p| {
                with_supply(p, |m| {
                    let c = m.iter_mut().find(|(a, _)| !a.is_root()).expect("asset").1;
                    c.issued = c.issued.checked_add(one).expect("a");
                })
            }),
        ),
        (
            "another asset removed",
            1,
            Box::new(|p| {
                with_supply(p, |m| {
                    m.retain(|a, _| a.is_root());
                })
            }),
        ),
        (
            "round number",
            2,
            Box::new(|p| {
                p.round = RoundState::from_parts(
                    p.round.number() + 1,
                    p.round.seated().to_vec(),
                    p.round.order().to_vec(),
                    p.round.produced().clone(),
                )
            }),
        ),
        (
            "rank order",
            2,
            Box::new(|p| {
                let mut s = p.round.seated().to_vec();
                s.swap(0, 1);
                p.round = RoundState::from_parts(
                    p.round.number(),
                    s,
                    p.round.order().to_vec(),
                    p.round.produced().clone(),
                );
            }),
        ),
        (
            "forging order",
            2,
            Box::new(|p| {
                let mut o = p.round.order().to_vec();
                o.swap(0, 1);
                p.round = RoundState::from_parts(
                    p.round.number(),
                    p.round.seated().to_vec(),
                    o,
                    p.round.produced().clone(),
                );
            }),
        ),
        (
            "blocks produced in the round",
            2,
            Box::new(|p| {
                let mut m = p.round.produced().clone();
                *m.values_mut().next().expect("entry") += 1;
                p.round = RoundState::from_parts(
                    p.round.number(),
                    p.round.seated().to_vec(),
                    p.round.order().to_vec(),
                    m,
                );
            }),
        ),
        (
            "a missed slot's time",
            3,
            Box::new(|p| p.missed[0].start_time += 1),
        ),
        (
            "a missed slot's account",
            3,
            Box::new(|p| p.missed[0].account = Address::from_bytes([0xEE; 32])),
        ),
        (
            "a missed slot added",
            3,
            Box::new(|p| {
                p.missed.push(crate::round_state::MissedSlot {
                    start_time: u32::MAX,
                    account: Address::from_bytes([1; 32]),
                })
            }),
        ),
        (
            "a nonce",
            4,
            Box::new(|p| change_account(p, |_| true, |a| a.set_nonce(a.nonce().wrapping_add(1)))),
        ),
        (
            "a ROOT balance",
            4,
            Box::new(move |p| {
                change_account(p, |_| true, |a| a.credit(AssetId::ROOT, one).unwrap_or(()))
            }),
        ),
        (
            "another asset's balance",
            4,
            Box::new(move |p| {
                change_account(
                    p,
                    |_| true,
                    |a| a.credit(AssetId::from_bytes([0x77; 32]), one).unwrap_or(()),
                )
            }),
        ),
        (
            "a name on an account",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.name().is_some() && !a.ever_validator(),
                    |a| a.set_name(Some(super::name("zzzzzz"))),
                )
            }),
        ),
        (
            "a vote's basis points",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.vote().is_some(),
                    |a| {
                        let mut v = a.vote().expect("vote").to_vec();
                        v[0].basis_points ^= 1;
                        a.set_vote(Some(v));
                    },
                )
            }),
        ),
        (
            "a vote withdrawn",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.vote().is_some(),
                    |a| {
                        if a.nonce() == 0 {
                            a.set_nonce(1);
                        }
                        a.set_vote(None);
                    },
                )
            }),
        ),
        (
            "a second key",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.auth().second_key().is_some(),
                    |a| {
                        let account = a.auth().account_key().cloned().expect("key");
                        a.set_auth(AuthRecord::KeyAndSecond {
                            account,
                            second: example_key("another second key"),
                        });
                    },
                )
            }),
        ),
        (
            "a multisig threshold",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.auth().is_multisig(),
                    |a| {
                        if let AuthRecord::Multisig { threshold, members } = a.auth().clone() {
                            let t = if usize::from(threshold) < members.len() {
                                threshold + 1
                            } else {
                                threshold - 1
                            };
                            a.set_auth(AuthRecord::Multisig {
                                threshold: t,
                                members,
                            });
                        }
                    },
                )
            }),
        ),
        (
            "a multisig member's order",
            4,
            Box::new(|p| {
                change_account(
                    p,
                    |a| a.auth().is_multisig(),
                    |a| {
                        if let AuthRecord::Multisig {
                            threshold,
                            mut members,
                        } = a.auth().clone()
                        {
                            members.swap(0, 1);
                            a.set_auth(AuthRecord::Multisig { threshold, members });
                        }
                    },
                )
            }),
        ),
        (
            "the validator flag",
            4,
            Box::new(|p| change_account(p, |a| !a.ever_validator(), |a| a.mark_validator())),
        ),
        (
            "a validator's status",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.status == ValidatorStatus::Active,
                    |v| v.status = ValidatorStatus::ResignedTemporarily,
                )
            }),
        ),
        (
            "a validator's resigned height",
            5,
            Box::new(|p| change_validator(p, |_| true, |v| v.resigned += 1)),
        ),
        (
            "a validator's registration height",
            5,
            Box::new(|p| change_validator(p, |_| true, |v| v.registered += 1)),
        ),
        (
            "a validator's consensus since",
            5,
            Box::new(|p| change_validator(p, |_| true, |v| v.keys.consensus.since += 1)),
        ),
        (
            "a validator's node since",
            5,
            Box::new(|p| change_validator(p, |_| true, |v| v.keys.node.since += 1)),
        ),
        (
            "a validator's consensus key",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |_| true,
                    |v| v.keys.consensus.key = example_key("replaced consensus"),
                )
            }),
        ),
        (
            "a validator's node key",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |_| true,
                    |v| v.keys.node.key = example_key("replaced node"),
                )
            }),
        ),
        (
            "a pending key's id",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.keys.pending_consensus.is_some(),
                    |v| {
                        v.keys.pending_consensus = Some((
                            KeyRecord {
                                key: example_key("other pending"),
                                since: 1,
                            },
                            5,
                        ))
                    },
                )
            }),
        ),
        (
            "a pending key's since",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.keys.pending_consensus.is_some(),
                    |v| v.keys.pending_consensus.as_mut().expect("p").0.since += 1,
                )
            }),
        ),
        (
            "a pending key's round",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.keys.pending_consensus.is_some(),
                    |v| v.keys.pending_consensus.as_mut().expect("p").1 += 1,
                )
            }),
        ),
        (
            "a pending key cleared",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.keys.pending_consensus.is_some(),
                    |v| v.keys.pending_consensus = None,
                )
            }),
        ),
        (
            "terms: share",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.terms.is_some(),
                    |v| v.terms.as_mut().expect("t").share_bp ^= 1,
                )
            }),
        ),
        (
            "terms: days",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.terms.is_some(),
                    |v| {
                        let t = v.terms.as_mut().expect("t");
                        t.interval_days = if t.interval_days == 1 { 7 } else { 1 };
                    },
                )
            }),
        ),
        (
            "terms: payout",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.terms.is_some(),
                    |v| v.terms.as_mut().expect("t").payout = Address::from_bytes([0x42; 32]),
                )
            }),
        ),
        (
            "terms: changed",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.terms.is_some(),
                    |v| v.terms.as_mut().expect("t").changed_at += 1,
                )
            }),
        ),
        (
            "terms removed",
            5,
            Box::new(|p| change_validator(p, |v| v.terms.is_some(), |v| v.terms = None)),
        ),
        (
            "blocks produced",
            5,
            Box::new(|p| change_validator(p, |_| true, |v| v.production.produced += 1)),
        ),
        (
            "forged fees",
            5,
            Box::new(move |p| {
                change_validator(
                    p,
                    |_| true,
                    |v| {
                        v.production.forged_fees = v
                            .production
                            .forged_fees
                            .checked_add(one)
                            .unwrap_or(Amount::ZERO)
                    },
                )
            }),
        ),
        (
            "burned fees",
            5,
            Box::new(move |p| {
                change_validator(
                    p,
                    |_| true,
                    |v| {
                        v.production.burned_fees = v
                            .production
                            .burned_fees
                            .checked_add(one)
                            .unwrap_or(Amount::ZERO)
                    },
                )
            }),
        ),
        (
            "forged rewards",
            5,
            Box::new(move |p| {
                change_validator(
                    p,
                    |_| true,
                    |v| {
                        v.production.forged_rewards = v
                            .production
                            .forged_rewards
                            .checked_add(one)
                            .unwrap_or(Amount::ZERO)
                    },
                )
            }),
        ),
        (
            "donations",
            5,
            Box::new(move |p| {
                change_validator(
                    p,
                    |_| true,
                    |v| {
                        v.production.donations = v
                            .production
                            .donations
                            .checked_add(one)
                            .unwrap_or(Amount::ZERO)
                    },
                )
            }),
        ),
        (
            "last block",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.production.last_block.is_some(),
                    |v| v.production.last_block = Some([0xAB; 32]),
                )
            }),
        ),
        (
            "last block removed",
            5,
            Box::new(|p| {
                change_validator(
                    p,
                    |v| v.production.last_block.is_some(),
                    |v| v.production.last_block = None,
                )
            }),
        ),
        (
            "a membership added",
            6,
            Box::new(|p| {
                p.ledger.parts_mut().key_index.add(
                    KeyId([0xCD; 32]),
                    Membership {
                        role: MembershipRole::Proven,
                        holder: Address::from_bytes([3; 32]),
                    },
                );
            }),
        ),
        (
            "a membership's role",
            6,
            Box::new(|p| {
                let (kid, m) = {
                    let (k, s) = p.ledger.key_index().iter().next().expect("entry");
                    (*k, *s.iter().next().expect("m"))
                };
                let parts = p.ledger.parts_mut();
                parts.key_index.remove(&kid, &m);
                let role = if m.role == MembershipRole::Proven {
                    MembershipRole::Member
                } else {
                    MembershipRole::Proven
                };
                parts.key_index.add(
                    kid,
                    Membership {
                        role,
                        holder: m.holder,
                    },
                );
            }),
        ),
        (
            "a membership removed",
            6,
            Box::new(|p| {
                let (kid, m) = {
                    let (k, s) = p.ledger.key_index().iter().next().expect("entry");
                    (*k, *s.iter().next().expect("m"))
                };
                p.ledger.parts_mut().key_index.remove(&kid, &m);
            }),
        ),
        (
            "a name's registration",
            7,
            Box::new(|p| name_change(p, |r| r.registered_at += 1)),
        ),
        (
            "a name's transfers",
            7,
            Box::new(|p| name_change(p, |r| r.transfer_count += 1)),
        ),
        (
            "a name's last claim",
            7,
            Box::new(|p| name_change(p, |r| r.last_claim_at += 1)),
        ),
        (
            "a name's holder",
            7,
            Box::new(|p| name_change(p, |r| r.holder = Address::from_bytes([0x99; 32]))),
        ),
    ];
    for (what, section, change) in cases {
        let mut after = base.clone();
        change(&mut after);
        assert_eq!(changed_section(&base, &after), section, "{what}");
    }
}

fn name_change(parts: &mut Parts, change: impl FnOnce(&mut NameRecord)) {
    let (name, mut record) = {
        let (n, r) = parts.ledger.names().iter().next().expect("a name");
        (n.clone(), r.clone())
    };
    change(&mut record);
    parts.ledger.parts_mut().names.set(name, Some(record));
}
