//! The check after a block is made on what the block touched, and gives the verdict of the
//! full recount.
//!
//! The ledger here holds what `run_block` holds at row 10: the block's scope, open, with the
//! before-images of every account, counter and escrow total the block's transactions touched. Random
//! blocks of valid operations run on a ledger with the asset layer, the escrow and several assets; a
//! defect (a credit that skips `hosted`, a debit made twice, a balance that vanishes) is then put in
//! by raw writes after a consistent operation that touched the same account and asset, which is
//! where a defect of a handler would be. `check_supply_touched` must give exactly the answer of
//! `check_supply`: the same `Ok`, or the same error with the same asset and numbers.

use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::{Address, Amount, AssetId};

use super::asset_layer::{asset, create};
use super::{Rng, address};
use crate::escrow::{EscrowEntry, EscrowKind};
use crate::ledger::Ledger;
use crate::supply::{check_supply, check_supply_touched};

const HEIGHT: u32 = 9;

fn world() -> Ledger {
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    ledger.activate_escrow(1).expect("the escrow");
    for byte in 1..=3_u8 {
        create(
            &mut ledger,
            byte,
            address(byte),
            1_000_000_000,
            &[(address(10), 5_000_000), (address(11), 5_000_000)],
        )
        .expect("create");
    }
    for byte in 0..12_u8 {
        ledger
            .record_issued(AssetId::ROOT, Amount::new(1_000_000_000))
            .expect("issued");
        ledger
            .credit(address(byte), AssetId::ROOT, Amount::new(1_000_000_000))
            .expect("fund");
    }
    check_supply(&ledger, 1).expect("the world is consistent");
    ledger
}

fn pick_asset(rng: &mut Rng) -> AssetId {
    if rng.chance(40) {
        AssetId::ROOT
    } else {
        asset(1 + u8::try_from(rng.below(3)).expect("small"))
    }
}

fn pick_account(rng: &mut Rng) -> Address {
    address(10 + u8::try_from(rng.below(2)).expect("small"))
}

/// One consistent operation.
fn operation(ledger: &mut Ledger, rng: &mut Rng, open: &mut Vec<EscrowId>, serial: &mut u8) {
    let asset = pick_asset(rng);
    let (from, to) = (
        pick_account(rng),
        address(u8::try_from(rng.below(12)).expect("small")),
    );
    let amount = Amount::new(1 + u128::from(rng.below(1_000)));
    match rng.below(5) {
        0 | 1 => {
            if ledger.debit(from, asset, amount).is_ok() {
                ledger.credit(to, asset, amount).expect("credit");
            }
        }
        2 => {
            ledger.record_issued(asset, amount).expect("issued");
            ledger.credit(to, asset, amount).expect("credit");
        }
        3 => {
            if ledger.debit(from, asset, amount).is_ok() {
                ledger.record_burned(asset, amount).expect("burned");
            }
        }
        _ => {
            if let Some(id) = open.pop() {
                let to = address(10);
                ledger.close_escrow_entry(&id, to).expect("close");
            } else {
                *serial += 1;
                let id = EscrowId::from_bytes([*serial; 32]);
                let entry = EscrowEntry {
                    kind: EscrowKind::TimeLock { unlock_slot: 90 },
                    asset,
                    amount: amount.units(),
                    sender: from,
                    recipient: to,
                };
                if ledger.open_escrow_entry(id, entry).is_ok() {
                    open.push(id);
                }
            }
        }
    }
}

/// A defect: after a consistent operation on `account` and `asset`, a raw write breaks one sum.
fn defect(ledger: &mut Ledger, kind: u64, account: Address, asset: AssetId) {
    let amount = Amount::new(7);
    match kind {
        // A credit that skips `hosted` (issued and hosted both low by the amount, so the counters
        // still agree with each other and only the balances disagree).
        0 => {
            ledger.record_issued(asset, amount).expect("issued");
            ledger.credit(account, asset, amount).expect("credit");
            let mut counters = *ledger.supply().get(&asset).expect("registered");
            counters.hosted = counters.hosted.checked_sub(amount).expect("sub");
            counters.issued = counters.issued.checked_sub(amount).expect("sub");
            ledger
                .parts_mut()
                .supply
                .restore_counters(asset, Some(counters));
        }
        // A debit made twice on the account (the counter once).
        1 => {
            ledger.debit(account, asset, amount).expect("debit");
            ledger.record_burned(asset, amount).expect("burned");
            let mut again = ledger.account(&account).cloned().expect("the account");
            again.debit(asset, amount).expect("debit again");
            ledger.parts_mut().accounts.put(again).expect("put");
        }
        // A balance that vanishes: a credit whose account write is lost.
        _ => {
            ledger.record_issued(asset, amount).expect("issued");
            ledger.credit(account, asset, amount).expect("credit");
            let mut lost = ledger.account(&account).cloned().expect("the account");
            lost.debit(asset, amount).expect("debit");
            ledger.parts_mut().accounts.put(lost).expect("put");
        }
    }
}

fn same(ledger: &Ledger, what: &str) -> Result<(), String> {
    let full = check_supply(ledger, HEIGHT);
    let touched = check_supply_touched(ledger, HEIGHT);
    if format!("{full:?}") == format!("{touched:?}") {
        full.map_err(|error| error.to_string())
    } else {
        panic!("{what}: the full check says {full:?} and the touched check says {touched:?}");
    }
}

#[test]
fn the_check_on_what_the_block_touched_gives_the_verdict_of_the_full_recount() {
    let (mut passes, mut stops) = (0, 0);
    for seed in 1..=500_u64 {
        let mut rng = Rng::new(seed);
        let mut ledger = world();
        let mut open = Vec::new();
        let mut serial = 0_u8;
        ledger.begin_scope();
        for _ in 0..(1 + rng.index(4)) {
            ledger.begin_scope();
            for _ in 0..(1 + rng.index(4)) {
                operation(&mut ledger, &mut rng, &mut open, &mut serial);
            }
            let _ = ledger.end_scope();
        }
        let defective = rng.chance(60);
        if defective {
            ledger.begin_scope();
            defect(
                &mut ledger,
                rng.below(3),
                pick_account(&mut rng),
                pick_asset(&mut rng),
            );
            let _ = ledger.end_scope();
        }
        match same(&ledger, &format!("seed {seed}")) {
            Ok(()) => {
                assert!(!defective, "seed {seed}: the defect is caught");
                passes += 1;
            }
            Err(_) => {
                assert!(defective, "seed {seed}: a consistent block passes");
                stops += 1;
            }
        }
    }
    assert!(
        passes > 100 && stops > 100,
        "{passes} passes and {stops} stops"
    );
}

#[test]
fn an_account_left_out_of_the_images_is_found_by_the_full_recount_and_not_by_the_touched_one() {
    // The residual, stated: a defect that changes an account without its before-image (a
    // write that skips the journal) is not seen by the check on what the block touched. It breaks the
    // revert as well, and the full recount at the next start, import or replay finds it.
    let mut ledger = world();
    ledger.begin_scope();
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1))
        .expect("an operation of the block");
    ledger
        .credit(address(0), AssetId::ROOT, Amount::new(1))
        .expect("an operation of the block");
    let mut raw = ledger.account(&address(5)).cloned().expect("the account");
    raw.credit(asset(1), Amount::new(3)).expect("credit");
    ledger.parts_mut().accounts.put(raw).expect("put");
    assert_eq!(check_supply_touched(&ledger, HEIGHT), Ok(()));
    assert!(check_supply(&ledger, HEIGHT).is_err());
}

#[test]
fn without_an_open_scope_the_check_is_the_full_one() {
    let mut ledger = world();
    let mut raw = ledger.account(&address(5)).cloned().expect("the account");
    raw.credit(asset(1), Amount::new(3)).expect("credit");
    ledger.parts_mut().accounts.put(raw).expect("put");
    assert_eq!(
        format!("{:?}", check_supply_touched(&ledger, HEIGHT)),
        format!("{:?}", check_supply(&ledger, HEIGHT))
    );
    assert!(check_supply_touched(&ledger, HEIGHT).is_err());
}

#[test]
fn the_sums_are_wide_enough_for_balances_near_the_top_of_128_bits() {
    // Two holders of an asset whose supply is the most there can be: the sums before and after pass
    // 128 bits when added to `hosted`, and the check still reads them right.
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    let big = Amount::new(u128::MAX / 2 + 1);
    ledger.record_issued(AssetId::ROOT, big).expect("issued");
    ledger
        .credit(address(1), AssetId::ROOT, big)
        .expect("credit");
    ledger
        .record_issued(AssetId::ROOT, Amount::new(u128::MAX - big.units()))
        .expect("issued");
    ledger
        .credit(
            address(2),
            AssetId::ROOT,
            Amount::new(u128::MAX - big.units()),
        )
        .expect("credit");
    check_supply(&ledger, 1).expect("consistent");
    ledger.begin_scope();
    ledger.debit(address(1), AssetId::ROOT, big).expect("debit");
    ledger
        .credit(address(3), AssetId::ROOT, big)
        .expect("credit");
    assert_eq!(check_supply_touched(&ledger, 2), Ok(()));
    assert_eq!(check_supply(&ledger, 2), Ok(()));
}
