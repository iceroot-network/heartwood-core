//! The fee floor by operation (`docs/spec/assets.md` sections 2 and 11): a `BURN` of an asset other
//! than ROOT pays the ordinary fee, the size term alone, where a ROOT `BURN` has a floor of 0; every
//! other operation answers as the floor by kind does.

use heartwood_crypto::assets::fees::{AssetFeeKey, addon_bytes_for, root_to_base_units};
use heartwood_crypto::assets::{TimeLockBounds, TimeLockEntry, TimeLockTransfer};
use heartwood_crypto::managers::{Hrp, Milestones};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{Burn, Operation, ROOT_ASSET, Transfer, TransferLine};
use heartwood_crypto::utils::fee_floor::{minimum_fee, minimum_fee_of};
use heartwood_primitives::{Address, AssetId};
use serde_json::{Map, json};

const MIN_FEE: u128 = 31_250_000_000_000;

fn defaults() -> Milestones {
    let mut names = Map::new();
    for key in AssetFeeKey::ALL {
        let surcharge = root_to_base_units(key.release_surcharge_root()).expect("a surcharge");
        let bytes = addon_bytes_for(surcharge, MIN_FEE).expect("exact");
        names.insert(key.name().to_owned(), json!(bytes));
    }
    let text = json!({"milestones": [{
        "height": 1, "dynamicFees.minFee": MIN_FEE.to_string(),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": names,
    }]})
    .to_string();
    Milestones::load(&text, Hrp::Tice).expect("loads")
}

fn burn(asset: [u8; 32]) -> Operation {
    Operation::Burn(Burn {
        asset_id: asset,
        amount: 1,
    })
}

#[test]
fn a_burn_of_another_asset_pays_the_size_term_alone_and_a_root_burn_nothing() {
    let milestones = defaults();
    let params = milestones.at(2);
    // An exit's size: 3,428 bytes with one signature is 214 units (`assets.md` section 2).
    let other = minimum_fee_of(&burn([7; 32]), 3_428, 1, 2, params).expect("a floor");
    assert_eq!(other, 214 * MIN_FEE);
    let root = minimum_fee_of(&burn(ROOT_ASSET), 3_428, 1, 2, params).expect("a floor");
    assert_eq!(root, 0);
    // The genesis block has no floor at all.
    assert_eq!(
        minimum_fee_of(&burn([7; 32]), 3_428, 1, 1, params).expect("a floor"),
        0
    );
}

#[test]
fn the_floor_by_operation_is_the_floor_by_kind_for_every_other_operation() {
    let milestones = defaults();
    let params = milestones.at(2);
    let transfer = Operation::Transfer(Transfer {
        asset_id: ROOT_ASSET,
        lines: vec![TransferLine {
            amount: 1,
            recipient: [1; 32],
        }],
    });
    for operation in [transfer, burn(ROOT_ASSET)] {
        for (length, signatures) in [(0, 0), (3_428, 1), (30_000, 5)] {
            assert_eq!(
                minimum_fee_of(&operation, length, signatures, 2, params),
                minimum_fee(operation.kind(), length, signatures, 2, params)
            );
        }
    }
    // Every kind that carries no operation of its own to decide is answered by its kind.
    assert!(OperationKind::ASSETS.len() == 13);
}

/// A time-locked transfer of `count` entries of one unit each, unlocking in slot 100.
fn time_lock(count: usize) -> Operation {
    let bounds = TimeLockBounds {
        max_entries: 256,
        last_slot: 536_870_911,
    };
    let entries = (0..count)
        .map(|index| {
            let recipient = Address::from_bytes([u8::try_from(index % 250).unwrap(); 32]);
            TimeLockEntry::new(1, recipient, 100, bounds).expect("an entry")
        })
        .collect();
    let body =
        TimeLockTransfer::new(AssetId::from_bytes([7; 32]), entries, bounds).expect("a transfer");
    Operation::TimeLockTransfer(body)
}

/// The surcharge of a time-locked transfer is paid once per entry (`assets.md` section 8): the
/// floor of 256 entries is above the floor of 2 by 254 surcharges at a given length, and the floor
/// by kind (one surcharge) is what the staged judgement no longer reads.
#[test]
fn the_surcharge_of_a_time_locked_transfer_is_paid_once_per_entry() {
    let milestones = defaults();
    let params = milestones.at(2);
    let per_entry = u128::from(
        addon_bytes_for(root_to_base_units(1).expect("1 ROOT"), MIN_FEE).expect("exact"),
    );
    let (length, signatures) = (6_000, 1);
    let two = minimum_fee_of(&time_lock(2), length, signatures, 2, params).expect("a floor");
    let many = minimum_fee_of(&time_lock(256), length, signatures, 2, params).expect("a floor");
    let by_kind = minimum_fee(
        OperationKind::TimeLockTransfer,
        length,
        signatures,
        2,
        params,
    )
    .expect("a floor");
    // The size term at this length: ceil((6,000 - 3,000) / 2) = 1,500 fee units.
    assert_eq!(by_kind, (per_entry + 1_500) * MIN_FEE);
    assert_eq!(two, (2 * per_entry + 1_500) * MIN_FEE);
    assert_eq!(many, (256 * per_entry + 1_500) * MIN_FEE);
    assert_eq!(many - two, 254 * per_entry * MIN_FEE);
}
