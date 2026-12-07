//! The independent witness of the asset layer's state, undo and restore against the specification's
//! model (`tools/seedbed-model`), group 1b (SR-25).
//!
//! `tests/data/make-ac1-states.py` drives the model over every accepted record of the nine asset
//! kinds in the stored vectors and dumps its states to `tests/data/ac1-states.txt`: `before`, `after`
//! and `restored` (see the script for what `restored` is: the model's snapshot result, equal to
//! `before` by construction). This module builds each as a Rust ledger and
//!
//! 1. compares the section hashes of each state with the model's (`supply`, `accounts`,
//!    `key_index`, `assets`, and `escrow` as the hash of the empty section);
//! 2. on `before`, inside a scope, carries the differences to `after` through the production
//!    mutators of the ledger and the authority transitions (a mechanical carrier in place of the
//!    handlers of the next group, which call the same mutators), and compares with the built `after`
//!    record for record;
//! 3. writes the scope's undo to its stored bytes, reads it back and restores with it (and with the
//!    one in memory), and compares with the built `restored` state, whose section hashes and whose
//!    full digest must equal those of `before`;
//! 4. at each of the three points exports the records and imports them again (a restart), where the
//!    ledger makes a state that passes the state's own check (the model's key index may hold keys
//!    that a validator reserved, which a ledger without validators cannot hold).
//!
//! The states that hold open escrow entries are built with them (the escrow section's hash is the
//! model's too). No transaction is built and nothing is signed.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::assets::{
    AssetName, AssetSymbol, AuthorityRole, Decimals, EscrowId, MetadataRef,
};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, SchemeId};

use crate::accounts::{Account, AuthRecord};
use crate::assets::authority::{
    accept_holder, cancel_proposal, propose_holder, renounce_authority,
};
use crate::assets::record::{AssetRecord, Authorities, AuthoritySlot, metadata_of};
use crate::assets::registry::AssetRegistry;
use crate::digest::ledger_sections;
use crate::errors::StateError;
use crate::escrow::{Escrow, EscrowEntry, EscrowKind};
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::machine::State;
use crate::persist::{self, StoreForms};
use crate::round_state::RoundState;
use crate::supply::{RootCounters, SupplyCounters, SupplyLedger};
use crate::undo::{BlockUndo, UndoLog};

const STATES: &str = include_str!("../../tests/data/ac1-states.txt");

fn hex32(text: &str) -> [u8; 32] {
    hex::decode_array::<32>(text).expect("32 bytes of hex")
}

fn amount(text: &str) -> Amount {
    Amount::new(text.parse::<u128>().expect("an amount"))
}

fn items(text: &str) -> Vec<&str> {
    if text == "-" {
        Vec::new()
    } else {
        text.split(',').collect()
    }
}

/// One dumped state, as lines.
#[derive(Default, Clone)]
struct Snap {
    supply: Vec<Vec<String>>,
    accounts: Vec<Vec<String>>,
    keyindex: Vec<Vec<String>>,
    assets: Vec<Vec<String>>,
    escrow: Vec<Vec<String>>,
    expect: Vec<String>,
}

struct Case {
    id: String,
    kind: String,
    before: Snap,
    after: Option<Snap>,
    restored: Option<Snap>,
}

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

fn parse() -> (BTreeMap<[u8; 32], AnyPublicKey>, Vec<Case>) {
    let mut keys = BTreeMap::new();
    let mut cases: Vec<Case> = Vec::new();
    let mut tag = "";
    for line in STATES.lines() {
        let fields = words(line);
        match fields[0].as_str() {
            "key" => {
                let bytes = hex::decode(&fields[2]).expect("a hex key");
                let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).expect("a key");
                assert_eq!(hex::encode(&key.key_id().0), fields[1]);
                keys.insert(key.key_id().0, key);
            }
            "case" => cases.push(Case {
                id: fields[1].clone(),
                kind: fields[3].clone(),
                before: Snap::default(),
                after: None,
                restored: None,
            }),
            "before" | "after" | "restored" => {
                tag = match fields[0].as_str() {
                    "before" => "before",
                    "after" => "after",
                    _ => "restored",
                };
                let case = cases.last_mut().expect("a case");
                match tag {
                    "after" => case.after = Some(Snap::default()),
                    "restored" => case.restored = Some(Snap::default()),
                    _ => {}
                }
            }
            "supply" | "account" | "keyindex" | "asset" | "escrow" | "escrowtotal" | "expect" => {
                let case = cases.last_mut().expect("a case");
                let snap = match tag {
                    "before" => &mut case.before,
                    "after" => case.after.as_mut().expect("after"),
                    _ => case.restored.as_mut().expect("restored"),
                };
                match fields[0].as_str() {
                    "supply" => snap.supply.push(fields),
                    "account" => snap.accounts.push(fields),
                    "keyindex" => snap.keyindex.push(fields),
                    "asset" => snap.assets.push(fields),
                    "expect" => snap.expect = fields[1..].to_vec(),
                    "escrow" => snap.escrow.push(fields),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    (keys, cases)
}

fn role(code: u8) -> MembershipRole {
    match code {
        0 => MembershipRole::Account,
        1 => MembershipRole::Second,
        2 => MembershipRole::Consensus,
        3 => MembershipRole::Node,
        6 => MembershipRole::Member,
        7 => MembershipRole::Proven,
        other => panic!("unknown membership role {other}"),
    }
}

fn slot(text: &str) -> AuthoritySlot {
    let parts: Vec<&str> = text.split(':').collect();
    match parts[0] {
        "p" => AuthoritySlot::Protocol,
        "r" => AuthoritySlot::Renounced,
        _ => AuthoritySlot::Held {
            holder: Address::from_bytes(hex32(parts[1])),
            pending: (parts[2] != "-").then(|| Address::from_bytes(hex32(parts[2]))),
        },
    }
}

fn record(fields: &[String]) -> AssetRecord {
    let text = |hex_text: &str| hex::decode(hex_text).expect("hex");
    let metadata: Option<MetadataRef> = (fields[5] != "-").then(|| {
        let (uri, hash) = fields[5].split_once(':').expect("uri:hash");
        metadata_of(&text(uri), hex32(hash)).expect("a URI")
    });
    AssetRecord {
        id: AssetId::from_bytes(hex32(&fields[1])),
        name: AssetName::parse(&text(&fields[2])).expect("a name"),
        symbol: AssetSymbol::parse(&text(&fields[3])).expect("a symbol"),
        decimals: Decimals::new(fields[4].parse().expect("decimals")).expect("decimals"),
        metadata,
        authorities: Authorities {
            asset: slot(&fields[6]),
        },
    }
}

fn auth(keys: &BTreeMap<[u8; 32], AnyPublicKey>, text: &str) -> AuthRecord {
    let key = |kid: &str| keys.get(&hex32(kid)).expect("a dumped key").clone();
    let parts: Vec<&str> = text.split(':').collect();
    match parts[0] {
        "-" => AuthRecord::None,
        "k" => AuthRecord::Key(key(parts[1])),
        "s" => AuthRecord::KeyAndSecond {
            account: key(parts[1]),
            second: key(parts[2]),
        },
        _ => AuthRecord::Multisig {
            threshold: parts[1].parse().expect("a threshold"),
            members: parts[2].split(',').map(key).collect(),
        },
    }
}

fn account(keys: &BTreeMap<[u8; 32], AnyPublicKey>, fields: &[String]) -> Account {
    let mut built = Account::empty(Address::from_bytes(hex32(&fields[1])));
    built.set_nonce(fields[2].parse().expect("a nonce"));
    for balance in items(&fields[3]) {
        let (asset, value) = balance.split_once(':').expect("asset:amount");
        built
            .credit(AssetId::from_bytes(hex32(asset)), amount(value))
            .expect("a balance");
    }
    built.set_auth(auth(keys, &fields[4]));
    built
}

/// The ledger a dumped state is, built on the raw parts.
fn build(keys: &BTreeMap<[u8; 32], AnyPublicKey>, snap: &Snap) -> Ledger {
    let mut ledger = Ledger::new();
    let parts = ledger.parts_mut();
    let counters = snap.supply.iter().map(|f| {
        let asset = AssetId::from_bytes(hex32(&f[1]));
        let root = (f.len() > 6).then(|| RootCounters {
            block_rewards: amount(&f[6]),
            burned_fees: amount(&f[7]),
            donations: amount(&f[8]),
        });
        (
            asset,
            SupplyCounters {
                issued: amount(&f[2]),
                burned: amount(&f[3]),
                migrated_out: amount(&f[4]),
                hosted: amount(&f[5]),
                root,
            },
        )
    });
    *parts.supply = SupplyLedger::from_counters(counters).expect("counters");
    for fields in &snap.accounts {
        let built = account(keys, fields);
        parts
            .vote_weights
            .account_changed(None, Some(&built))
            .expect("weights");
        parts.accounts.put(built).expect("put");
    }
    for fields in &snap.keyindex {
        let kid = KeyId(hex32(&fields[1]));
        for member in fields[2].split(',') {
            let (code, holder) = member.split_once(':').expect("code:holder");
            parts.key_index.add(
                kid,
                Membership {
                    role: role(code.parse().expect("a code")),
                    holder: Address::from_bytes(hex32(holder)),
                },
            );
        }
    }
    if snap.expect.get(4).is_some_and(|hash| hash != "-") {
        let mut escrow = Escrow::new(1);
        for fields in &snap.escrow {
            let kind = match fields[2].as_str() {
                "t" => EscrowKind::TimeLock {
                    unlock_slot: fields[7].parse().expect("a slot"),
                },
                _ => EscrowKind::Htlc {
                    hash_lock: hex32(&fields[7]),
                    expiry_height: fields[8].parse().expect("a height"),
                },
            };
            let entry = EscrowEntry {
                kind,
                asset: AssetId::from_bytes(hex32(&fields[3])),
                amount: fields[4].parse().expect("an amount"),
                sender: Address::from_bytes(hex32(&fields[5])),
                recipient: Address::from_bytes(hex32(&fields[6])),
            };
            escrow
                .open(EscrowId::from_bytes(hex32(&fields[1])), entry)
                .expect("an entry");
        }
        *parts.escrow = Some(escrow);
    }
    if snap.expect.get(3).is_some_and(|hash| hash != "-") {
        let mut registry = AssetRegistry::new(1);
        for fields in &snap.assets {
            registry.register_native(record(fields)).expect("a record");
        }
        *parts.assets = Some(registry);
    }
    ledger
}

fn balance_map(ledger: &Ledger) -> BTreeMap<(Address, AssetId), Amount> {
    let mut map = BTreeMap::new();
    for (address, account) in ledger.accounts().iter() {
        for (asset, held) in account.balances() {
            map.insert((*address, *asset), *held);
        }
    }
    map
}

/// The differences from `before` to `after`, carried through the ledger's production mutators.
fn carry(
    keys: &BTreeMap<[u8; 32], AnyPublicKey>,
    ledger: &mut Ledger,
    after: &Ledger,
    kind: &str,
) -> Result<(), StateError> {
    let before = ledger.clone();
    // The assets a creation registers.
    if let Some(registry) = after.assets() {
        for (id, record) in registry.iter() {
            if before.assets().and_then(|r| r.get(id)).is_none() {
                ledger.register_native(AssetRecord {
                    authorities: Authorities {
                        asset: record_slot_at_creation(record),
                    },
                    ..record.clone()
                })?;
            }
        }
    }
    // The balances: debits first, then credits.
    let (old, new) = (balance_map(&before), balance_map(after));
    let keys_of: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
    for (address, asset) in &keys_of {
        let (was, is) = (old.get(&(*address, *asset)), new.get(&(*address, *asset)));
        let (was, is) = (was.map_or(0, |a| a.units()), is.map_or(0, |a| a.units()));
        if is < was {
            ledger.debit(*address, *asset, Amount::new(was - is))?;
        }
    }
    for (address, asset) in &keys_of {
        let (was, is) = (old.get(&(*address, *asset)), new.get(&(*address, *asset)));
        let (was, is) = (was.map_or(0, |a| a.units()), is.map_or(0, |a| a.units()));
        if is > was {
            ledger.credit_asset(*address, *asset, Amount::new(is - was))?;
        }
    }
    // The counters.
    for (asset, now) in after.supply().iter() {
        let was = before.supply().get(asset).copied().unwrap_or_default();
        let up = |after: Amount, before: Amount| Amount::new(after.units() - before.units());
        if now.issued != was.issued {
            ledger.record_issued(*asset, up(now.issued, was.issued))?;
        }
        if now.burned != was.burned {
            ledger.record_burned(*asset, up(now.burned, was.burned))?;
        }
        if now.migrated_out != was.migrated_out {
            ledger.record_exited(*asset, up(now.migrated_out, was.migrated_out))?;
        }
        if let (Some(a), Some(b)) = (now.root, was.root) {
            ledger.record_block_subtotals(
                up(a.block_rewards, b.block_rewards),
                up(a.burned_fees, b.burned_fees),
                up(a.donations, b.donations),
            )?;
        }
    }
    // The nonce and the authentication record of each account.
    let addresses: BTreeSet<Address> = before
        .accounts()
        .iter()
        .map(|(a, _)| *a)
        .chain(after.accounts().iter().map(|(a, _)| *a))
        .collect();
    for address in addresses {
        let (was, is) = (before.account(&address), after.account(&address));
        let nonce = is.map_or(0, Account::nonce);
        let record = is.map_or(AuthRecord::None, |a| a.auth().clone());
        if was.map_or(0, Account::nonce) != nonce
            || was.map_or(AuthRecord::None, |a| a.auth().clone()) != record
        {
            ledger.modify_account(address, |target| {
                target.set_nonce(nonce);
                target.set_auth(record);
                Ok(())
            })?;
        }
    }
    // The key index.
    let _ = keys;
    let members = |l: &Ledger| -> BTreeSet<(KeyId, Membership)> {
        l.key_index()
            .iter()
            .flat_map(|(k, set)| set.iter().map(move |m| (*k, *m)))
            .collect()
    };
    let (was, is) = (members(&before), members(after));
    for (key, membership) in is.difference(&was) {
        ledger.add_membership(*key, *membership)?;
    }
    for (key, membership) in was.difference(&is) {
        ledger.remove_membership(*key, membership)?;
    }
    // The metadata and the authority slot of an asset that existed.
    if let (Some(old), Some(new)) = (before.assets(), after.assets()) {
        for (id, next) in new.iter() {
            let Some(prior) = old.get(id) else { continue };
            if prior.metadata != next.metadata {
                ledger.set_metadata(id, next.metadata.clone())?;
            }
            let (from, to) = (prior.authorities.asset, next.authorities.asset);
            if from != to {
                carry_slot(ledger, id, from, to, kind)?;
            }
        }
    }
    Ok(())
}

fn record_slot_at_creation(record: &AssetRecord) -> AuthoritySlot {
    record.authorities.asset
}

/// The transition the case's kind names, by the account the slots say.
fn carry_slot(
    ledger: &mut Ledger,
    id: &AssetId,
    from: AuthoritySlot,
    to: AuthoritySlot,
    kind: &str,
) -> Result<(), StateError> {
    let (AuthoritySlot::Held { holder, .. }, role) = (from, AuthorityRole::Asset) else {
        panic!("a slot changed from {from:?}");
    };
    ledger.change_authority(id, role, |slot| match (kind, to) {
        (
            "authority_propose",
            AuthoritySlot::Held {
                pending: Some(next),
                ..
            },
        ) => propose_holder(slot, &holder, next),
        ("authority_accept", AuthoritySlot::Held { holder: taker, .. }) => {
            accept_holder(slot, &taker)
        }
        ("authority_cancel", _) => cancel_proposal(slot, &holder),
        ("authority_renounce", AuthoritySlot::Renounced) => renounce_authority(slot, &holder),
        other => panic!("kind {other:?} does not change a slot"),
    })
}

/// The records of the ledger and back, where the ledger makes a state that passes the state's check.
fn restart(ledger: &Ledger) {
    let state = State::from_parts(
        ledger.clone(),
        RoundState::new(),
        Vec::new(),
        crate::testkit::tip(1, 0, 0),
        None,
    );
    if state.check().is_err() {
        return;
    }
    let forms = StoreForms {
        assets_from: ledger.assets().map(AssetRegistry::since),
        ..StoreForms::tally(None)
    };
    let records = persist::export_records(&state).expect("export");
    let layers = persist::export_layers(&state);
    let read = persist::import_records_with(&records, &layers, &forms).expect("import");
    assert_eq!(read, state, "a restart gives the state back");
    assert_eq!(persist::export_records(&read).expect("export"), records);
}

/// `log` as a block's stored undo record, written and read back.
fn stored_undo(ledger: &Ledger, log: &UndoLog) -> BlockUndo {
    let layers = ledger.assets().is_some();
    let undo = BlockUndo {
        transactions: vec![log.clone()],
        payout: UndoLog::new(),
        round_start: None,
        round: RoundState::new(),
        missed: Vec::new(),
        tip: crate::testkit::tip(1, 0, 0),
        block: heartwood_crypto::blocks::BlockId::from_bytes([3; 32]),
        tally: None,
        rules: None,
        layers,
    };
    let forms = StoreForms {
        assets_from: layers.then_some(1),
        ..StoreForms::tally(None)
    };
    let bytes = persist::encode_block_undo(&undo).expect("encode");
    let read = persist::decode_block_undo(&bytes, 2, &forms).expect("decode");
    assert_eq!(read, undo);
    read
}

#[test]
fn every_dumped_state_has_the_models_section_hashes() {
    let (keys, cases) = parse();
    let mut states = 0;
    let empty_escrow = crate::digest::section_hash("escrow", &[0; 8]);
    for case in &cases {
        for snap in [
            Some(&case.before),
            case.after.as_ref(),
            case.restored.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let ledger = build(&keys, snap);
            let [supply, accounts, key_index, assets, escrow] =
                ledger_sections(&ledger).expect("sections").hashes();
            let want =
                |index: usize| (snap.expect[index] != "-").then(|| hex32(&snap.expect[index]));
            assert_eq!(supply, want(0), "{}: supply", case.id);
            assert_eq!(accounts, want(1), "{}: accounts", case.id);
            assert_eq!(key_index, want(2), "{}: key_index", case.id);
            assert_eq!(assets, want(3), "{}: assets", case.id);
            assert_eq!(escrow, want(4), "{}: escrow", case.id);
            if snap.escrow.is_empty() {
                assert!(
                    want(4).is_none_or(|hash| hash == empty_escrow),
                    "{}: no entry, the empty section",
                    case.id
                );
            }
            states += 1;
        }
    }
    println!("AC1-WITNESS states compared {states}, skipped for an open escrow entry 0");
    assert!(states > 400);
}

#[test]
fn the_production_mutators_carry_before_to_after_and_the_undo_restores() {
    let (keys, cases) = parse();
    let mut carried = 0;
    for case in &cases {
        let (Some(after), Some(restored)) = (&case.after, &case.restored) else {
            continue;
        };
        let (before_ledger, after_ledger, restored_ledger) = (
            build(&keys, &case.before),
            build(&keys, after),
            build(&keys, restored),
        );
        restart(&before_ledger);
        let mut ledger = before_ledger.clone();
        ledger.begin_scope();
        carry(&keys, &mut ledger, &after_ledger, &case.kind)
            .unwrap_or_else(|e| panic!("{}: {e}", case.id));
        let log = ledger.end_scope();
        assert_eq!(
            ledger, after_ledger,
            "{}: the carried state is the model's after state",
            case.id
        );
        assert_eq!(
            before_ledger.escrow(),
            after_ledger.escrow(),
            "{}: no operation of the nine opens or closes an entry",
            case.id
        );
        crate::supply::check_supply(&ledger, 20).unwrap_or_else(|e| panic!("{}: {e}", case.id));
        restart(&ledger);
        let stored = stored_undo(&ledger, &log);
        let mut from_stored = ledger.clone();
        for log in stored.transactions.iter().rev() {
            log.restore(&mut from_stored)
                .expect("restore from the stored undo");
        }
        assert_eq!(
            from_stored, restored_ledger,
            "{}: the stored undo restores like the one in memory",
            case.id
        );
        ledger.restore(&log).expect("restore");
        restart(&ledger);
        assert_eq!(
            ledger, restored_ledger,
            "{}: the restored state is the model's snapshot result",
            case.id
        );
        assert_eq!(
            ledger, before_ledger,
            "{}: and it is the state before",
            case.id
        );
        assert_eq!(
            ledger_sections(&ledger).expect("sections").hashes(),
            ledger_sections(&before_ledger).expect("sections").hashes(),
            "{}: with the section hashes of before",
            case.id
        );
        carried += 1;
    }
    println!("AC1-WITNESS cases carried {carried}, skipped for an open escrow entry 0");
    assert!(carried > 100);
}
