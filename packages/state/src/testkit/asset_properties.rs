//! The properties of the asset layer's state over random states with
//! the asset layer, for the operations the next group's handlers make out of the ledger's mutators
//! (a creation, a transfer, a burn, an exit, a metadata update and the four authority operations):
//!
//! - **P-A apply**: the invariant holds after the change and only the expected sections of the digest
//!   changed (a refused operation changes nothing);
//! - **P-R revert**: restoring the scope's undo gives a state equal to the one before, record for
//!   record, with equal section hashes of every section;
//! - **P-S stored undo**: the undo written to its stored bytes and read back restores like the one in
//!   memory, and writes back to the same bytes;
//! - **P-T restart**: the state exported to its records and imported again equals the state in memory,
//!   before the change, after it and after the revert;
//! - **P-N nesting**: a change inside a transaction scope inside a block scope, the transaction
//!   refused, leaves the block scope's state as it was; reverting the block restores the state before;
//! - **P-2 twice**: restoring a log twice is harmless.
//!
//! Each property runs `L1_CASES` cases from `L1_SEED` (the environment; unset 2,000 and 0): case `i`
//! builds its state from `Rng::new(L1_SEED + i)`. Each prints `L1-P <id> cases=<n> seed=<s>
//! failures=0` when it ends; a failing case panics with its seed.

use std::collections::BTreeSet;
// The wall time of a property is printed for the gate's page; no rule reads a clock.
#[allow(clippy::disallowed_types)]
use std::time::Instant;

use heartwood_crypto::assets::AuthorityRole;
use heartwood_primitives::{Address, Amount, AssetId};

use super::asset_layer::{create, pointer, record};
use super::{Parts, Rng, random_parts, tip};
use crate::assets::authority::{
    accept_holder, cancel_proposal, propose_holder, renounce_authority,
};
use crate::assets::registry::AssetRegistry;
use crate::digest::ledger_sections;
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::machine::State;
use crate::persist::{self, StoreForms};
use crate::round_state::RoundState;
use crate::supply::check_supply;
use crate::undo::{BlockUndo, UndoLog};

fn limits() -> (u64, u64) {
    let read = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(default)
    };
    (read("L1_CASES", 2_000), read("L1_SEED", 0))
}

/// A state of the kit with the asset layer on top: the kit's other asset is registered, and a few
/// native assets are created on the ledger's own calls.
fn asset_parts(rng: &mut Rng) -> Parts {
    let size = 3 + rng.index(10);
    let mut parts = random_parts(rng, size);
    let holders: Vec<Address> = parts.ledger.accounts().iter().map(|(a, _)| *a).collect();
    {
        let raw = parts.ledger.parts_mut();
        let mut registry = AssetRegistry::new(1);
        let others: Vec<AssetId> = raw
            .supply
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !a.is_root())
            .collect();
        for (n, asset) in others.into_iter().enumerate() {
            let mut kit = record(1, holders[n % holders.len()]);
            kit.id = asset;
            registry.register_native(kit).expect("a record");
        }
        *raw.assets = Some(registry);
    }
    for n in 0..rng.index(4) {
        let byte = 100 + u8::try_from(n).expect("small");
        let creator = holders[rng.index(holders.len())];
        let supply = 1 + u128::from(rng.below(1 << 40));
        let first = holders[rng.index(holders.len())];
        let list: Vec<(Address, u128)> = if first == creator {
            Vec::new()
        } else {
            vec![(first, supply / 3)]
        };
        create(&mut parts.ledger, byte, creator, supply, &list).expect("a creation");
    }
    parts
}

fn accounts(ledger: &Ledger) -> Vec<Address> {
    ledger.accounts().iter().map(|(a, _)| *a).collect()
}

fn registered(ledger: &Ledger) -> Vec<AssetId> {
    ledger
        .assets()
        .map(|r| r.iter().map(|(id, _)| *id).collect())
        .unwrap_or_default()
}

/// The sections of the digest an operation may change, by the position of `hashes()`: supply,
/// accounts, key_index, assets.
fn allowed(kind: &str) -> [bool; 4] {
    match kind {
        "create" => [true, true, false, true],
        "transfer" => [false, true, false, false],
        "burn" | "exit" => [true, true, false, false],
        _ => [false, false, false, true],
    }
}

/// One random operation, made inside the open scope: its kind and its result (a refusal changes
/// nothing).
fn random_op(ledger: &mut Ledger, rng: &mut Rng) -> (&'static str, Result<(), StateError>) {
    let people = accounts(ledger);
    let assets = registered(ledger);
    let pick = |rng: &mut Rng, items: &[Address]| items[rng.index(items.len())];
    match rng.below(6) {
        0 => {
            let byte = u8::try_from(150 + rng.below(100)).expect("small");
            let creator = pick(rng, &people);
            let supply = 1 + u128::from(rng.below(1 << 40));
            let other = pick(rng, &people);
            let list = if other == creator {
                Vec::new()
            } else {
                vec![(other, supply / 2)]
            };
            ("create", create(ledger, byte, creator, supply, &list))
        }
        1..=3 => {
            let asset = if assets.is_empty() || rng.chance(30) {
                AssetId::ROOT
            } else {
                assets[rng.index(assets.len())]
            };
            let from = pick(rng, &people);
            let held = ledger
                .account(&from)
                .map_or(0, |a| a.balance(asset).units());
            if held == 0 {
                return ("transfer", Ok(()));
            }
            let amount = Amount::new(
                1 + u128::from(rng.below(u64::try_from(held.min(1 << 60)).unwrap_or(1)))
                    .min(held - 1),
            );
            let kind = match rng.below(3) {
                0 => "burn",
                1 if !asset.is_root() => "exit",
                _ => "transfer",
            };
            let result = ledger.debit(from, asset, amount).and_then(|()| match kind {
                "burn" => ledger.record_burned(asset, amount),
                "exit" => ledger.record_exited(asset, amount),
                _ => ledger.credit_asset(pick(rng, &people), asset, amount),
            });
            (kind, result)
        }
        4 => {
            if assets.is_empty() {
                return ("metadata", Ok(()));
            }
            let asset = assets[rng.index(assets.len())];
            let to = rng.chance(70).then(|| {
                pointer(
                    "https://example.org/m.json",
                    u8::try_from(rng.below(250)).expect("small"),
                )
            });
            ("metadata", ledger.set_metadata(&asset, to))
        }
        _ => {
            if assets.is_empty() {
                return ("authority", Ok(()));
            }
            let asset = assets[rng.index(assets.len())];
            let (by, to) = (pick(rng, &people), pick(rng, &people));
            let result =
                ledger.change_authority(&asset, AuthorityRole::Asset, |slot| match rng.below(4) {
                    0 => propose_holder(slot, &by, to),
                    1 => accept_holder(slot, &by),
                    2 => cancel_proposal(slot, &by),
                    _ => renounce_authority(slot, &by),
                });
            ("authority", result)
        }
    }
}

fn state_of(parts: &Parts, ledger: &Ledger) -> State {
    Parts {
        ledger: ledger.clone(),
        ..parts.clone()
    }
    .into_state()
}

fn forms() -> StoreForms {
    StoreForms {
        assets_from: Some(1),
        ..StoreForms::tally(None)
    }
}

fn block_undo(parts: &Parts, log: UndoLog, rng: &mut Rng) -> BlockUndo {
    BlockUndo {
        transactions: vec![log],
        payout: UndoLog::new(),
        round_start: None,
        round: RoundState::new(),
        missed: Vec::new(),
        tip: tip(parts.tip.height, 0, 0),
        block: heartwood_crypto::blocks::BlockId::from_bytes(rng.bytes32()),
        tally: None,
        rules: None,
        layers: true,
    }
}

/// Run `body` for every case and print the property's line.
fn run(id: &str, body: impl Fn(u64, &mut Rng)) {
    let (cases, seed) = limits();
    #[allow(clippy::disallowed_types)]
    let start = Instant::now();
    for case in 0..cases {
        let mut rng = Rng::new(seed.wrapping_add(case));
        body(seed.wrapping_add(case), &mut rng);
    }
    println!(
        "L1-P {id} cases={cases} seed={seed} failures=0 ({} ms)",
        start.elapsed().as_millis()
    );
}

#[test]
fn p_a_apply_keeps_the_invariant_and_changes_only_the_expected_sections() {
    run("state_apply", |at, rng| {
        let parts = asset_parts(rng);
        let mut ledger = parts.ledger.clone();
        let before = ledger_sections(&ledger).expect("sections").hashes();
        ledger.begin_scope();
        let (kind, result) = random_op(&mut ledger, rng);
        let log = ledger.end_scope();
        let after = ledger_sections(&ledger).expect("sections").hashes();
        if result.is_err() {
            ledger.restore(&log).expect("restore");
            assert_eq!(
                ledger, parts.ledger,
                "seed {at}: a refusal is undone by its scope"
            );
            return;
        }
        check_supply(&ledger, 9).unwrap_or_else(|e| panic!("seed {at} {kind}: {e}"));
        state_of(&parts, &ledger)
            .check()
            .unwrap_or_else(|e| panic!("seed {at} {kind}: {e}"));
        for (index, allowed) in allowed(kind).into_iter().enumerate() {
            assert!(
                allowed || before[index] == after[index],
                "seed {at} {kind}: section {index} changed"
            );
        }
    });
}

#[test]
fn p_r_revert_restores_the_state_and_every_section() {
    run("state_revert", |at, rng| {
        let parts = asset_parts(rng);
        let mut ledger = parts.ledger.clone();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let log = ledger.end_scope();
        ledger.restore(&log).expect("restore");
        assert_eq!(ledger, parts.ledger, "seed {at}");
        assert_eq!(
            ledger_sections(&ledger).expect("sections"),
            ledger_sections(&parts.ledger).expect("sections"),
            "seed {at}"
        );
    });
}

#[test]
fn p_s_a_stored_undo_restores_like_the_one_in_memory() {
    run("state_stored_undo", |at, rng| {
        let parts = asset_parts(rng);
        let mut ledger = parts.ledger.clone();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let log = ledger.end_scope();
        let undo = block_undo(&parts, log, rng);
        let bytes = persist::encode_block_undo(&undo).expect("encode");
        let height = parts.tip.height.saturating_add(1);
        let read = persist::decode_block_undo(&bytes, height, &forms()).expect("decode");
        assert_eq!(read, undo, "seed {at}");
        assert_eq!(
            persist::encode_block_undo(&read).expect("encode"),
            bytes,
            "seed {at}"
        );
        for log in read.transactions.iter().rev() {
            log.restore(&mut ledger).expect("restore");
        }
        assert_eq!(ledger, parts.ledger, "seed {at}");
    });
}

#[test]
fn p_t_restart_gives_an_equal_state_before_after_and_reverted() {
    run("state_restart", |at, rng| {
        let parts = asset_parts(rng);
        let again = |state: &State| {
            let records = persist::export_records(state).expect("export");
            let layers = persist::export_layers(state);
            let read = persist::import_records_with(&records, &layers, &forms()).expect("import");
            assert_eq!(&read, state, "seed {at}");
            assert_eq!(
                persist::export_records(&read).expect("export"),
                records,
                "seed {at}"
            );
            assert_eq!(persist::export_layers(&read), layers, "seed {at}");
        };
        again(&state_of(&parts, &parts.ledger));
        let mut ledger = parts.ledger.clone();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let log = ledger.end_scope();
        again(&state_of(&parts, &ledger));
        ledger.restore(&log).expect("restore");
        again(&state_of(&parts, &ledger));
    });
}

#[test]
fn p_n_a_refused_transaction_inside_a_block_leaves_the_block_scope_alone() {
    run("state_nesting", |at, rng| {
        let parts = asset_parts(rng);
        let mut ledger = parts.ledger.clone();
        ledger.begin_scope();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let first = ledger.end_scope();
        assert!(first.record_count() < usize::MAX);
        let after_first = ledger.clone();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let refused = ledger.end_scope();
        ledger
            .restore(&refused)
            .expect("the refused transaction is restored");
        assert_eq!(ledger, after_first, "seed {at}");
        let block = ledger.end_scope();
        ledger.restore(&block).expect("revert");
        assert_eq!(ledger, parts.ledger, "seed {at}");
    });
}

#[test]
fn p_2_restoring_a_log_twice_is_harmless() {
    run("state_restore_twice", |at, rng| {
        let parts = asset_parts(rng);
        let mut ledger = parts.ledger.clone();
        ledger.begin_scope();
        let _ = random_op(&mut ledger, rng);
        let log = ledger.end_scope();
        ledger.restore(&log).expect("restore");
        ledger.restore(&log).expect("restore again");
        assert_eq!(ledger, parts.ledger, "seed {at}");
    });
}

#[test]
fn the_properties_run_over_distinct_states() {
    let mut seen = BTreeSet::new();
    for seed in 0..50 {
        let parts = asset_parts(&mut Rng::new(seed));
        seen.insert(parts.ledger.assets().map_or(0, AssetRegistry::len));
    }
    assert!(
        seen.len() > 1,
        "the generator makes states of several sizes"
    );
}
