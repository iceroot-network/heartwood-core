//! The fee floor of a time-locked transfer in the staged judgement (`docs/spec/assets.md` section
//! 8): the surcharge is paid once per entry, so a 256-entry transfer has a floor above a 2-entry
//! one by 254 surcharges at one length, and the floor the driver reads is the transaction's own.

mod common;

use common::Actor;
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::assets::fees::{AssetFeeKey, addon_bytes_for, root_to_base_units};
use heartwood_crypto::managers::{Hrp, Milestones, SeedbedFeatures};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::utils::fee_floor::{fee_floor_times, minimum_fee};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{Address, Amount, AssetId, ChainIdentity, SigningContext, SigningScope};
use heartwood_state::ApplyContext;
use heartwood_transactions::handlers::transaction::{fee_floor, signature_count};
use serde_json::{Map, json};

const MIN_FEE: u128 = 31_250_000_000_000;
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn milestones() -> Milestones {
    let mut names = Map::new();
    for key in AssetFeeKey::ALL {
        let surcharge = root_to_base_units(key.release_surcharge_root()).expect("a surcharge");
        names.insert(
            key.name().to_owned(),
            json!(addon_bytes_for(surcharge, MIN_FEE).expect("exact")),
        );
    }
    let text = json!({"milestones": [{
        "height": 1, "dynamicFees.minFee": MIN_FEE.to_string(),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": names,
    }]})
    .to_string();
    Milestones::load(&text, Hrp::Tice).expect("loads")
}

fn transfer_of(count: usize, scope: &SigningScope, rules: &TxRules) -> Transaction<Operation> {
    let actor = &Actor::universe(1)[0];
    let builder = Builder::new(actor.address, 2, Amount::new(0), scope, rules);
    let entries: Vec<(Address, u128, u32)> = (0..count)
        .map(|index| {
            (
                Address::from_bytes([u8::try_from(index % 250).unwrap(); 32]),
                1,
                100,
            )
        })
        .collect();
    let unsigned = builder
        .time_lock_transfer(AssetId::from_bytes([7; 32]), &entries)
        .expect("a transfer");
    builder.sign(&unsigned, &[actor.member(0)]).expect("signed")
}

#[test]
fn a_time_locked_transfer_pays_its_surcharge_once_per_entry_in_the_staged_judgement() {
    selftest::run().expect("the verifier's self-test");
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let rules = TxRules {
        seedbed: SeedbedFeatures {
            time_locks: true,
            ..SeedbedFeatures::default()
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: 536_870_911,
        }),
        ..TxRules::default()
    };
    let milestones = milestones();
    let params = milestones.at(2);
    let ctx = ApplyContext {
        height: 2,
        params,
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let per_entry = u128::from(
        addon_bytes_for(root_to_base_units(1).expect("1 ROOT"), MIN_FEE).expect("exact"),
    );
    let allowance = 3_000;
    let mut floors = Vec::new();
    for count in [1_usize, 2, 256] {
        let tx = transfer_of(count, &scope, &rules);
        let floor = fee_floor(&ctx, &tx).expect("a floor");
        let (length, signatures) = (
            u64::try_from(tx.len()).unwrap(),
            u64::try_from(signature_count(&tx)).unwrap(),
        );
        let expected = fee_floor_times(
            length,
            signatures,
            allowance,
            per_entry,
            u128::try_from(count).unwrap(),
            MIN_FEE,
        )
        .expect("a floor");
        assert_eq!(floor, expected, "{count} entries");
        if count > 1 {
            // The floor by kind (one surcharge) is the bug this floor replaces.
            let by_kind = minimum_fee(
                OperationKind::TimeLockTransfer,
                tx.len(),
                signature_count(&tx),
                2,
                params,
            )
            .expect("a floor");
            assert!(floor > by_kind, "{count} entries");
        }
        floors.push(floor);
    }
    assert!(floors[0] < floors[1] && floors[1] < floors[2]);
}
