//! Group ID2-B: the supply counters and the conservation rule.
//!
//! - the counters' own behaviour (checked sums, atomic subtotals, a registered asset only);
//! - I12: the supply counters of the stored chains, derived from the blocks alone (the genesis
//!   issuance, each header's reward, each transaction's fee and `BURN` amounts, the milestone's
//!   donations) and compared with the reference at every height;
//! - P-ID6: conservation after random block sequences with reverts, with `issued` and `burned`
//!   following the definitions of `economics.md`, and the fault test, which injects a violation
//!   at one block and expects the check to stop there.
//!
//! No ledger takes part: a small model holds balances next to the counters, and the payout is the
//! one `block_state::payout_effects` derives.

#![allow(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use heartwood_crypto::blocks::{decode_block, economics_hash};
use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::StateError;
use heartwood_state::accounts::AccountRepository;
use heartwood_state::block_state::{payout_effects, total_fee};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::supply::{
    RootCounters, SupplyCounters, SupplyLedger, check_conservation, check_hosted_matches_balances,
};
use proptest::prelude::*;
use serde_json::Value;

const IDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id");
const ROOT: AssetId = AssetId::ROOT;

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn amount(units: u128) -> Amount {
    Amount::new(units)
}

fn other_asset() -> AssetId {
    AssetId::from_bytes([9; 32])
}

// ---- the counters ---------------------------------------------------------------------------------

#[test]
fn a_new_ledger_balances_with_root_only() {
    let supply = SupplyLedger::new();
    assert_eq!(supply.iter().count(), 1);
    assert_eq!(check_conservation(&supply, 1), Ok(()));
    assert_eq!(supply.root_supply(), Ok(Amount::ZERO));
    assert_eq!(supply.check_subtotals(), Ok(()));
}

#[test]
fn the_counters_are_sums_in_checked_u128() {
    let mut supply = SupplyLedger::new();
    supply.record_issued(ROOT, amount(10)).unwrap();
    supply.record_credit(ROOT, amount(10)).unwrap();
    supply.record_burned(ROOT, amount(4)).unwrap();
    supply.record_debit(ROOT, amount(4)).unwrap();
    let counters = supply.get(&ROOT).unwrap();
    assert_eq!(counters.issued, amount(10));
    assert_eq!(counters.burned, amount(4));
    assert_eq!(counters.hosted, amount(6));
    assert_eq!(counters.migrated_out, Amount::ZERO);
    assert_eq!(supply.root_supply(), Ok(amount(6)));
    assert_eq!(check_conservation(&supply, 2), Ok(()));

    // A sum past 128 bits is amount_overflow and changes nothing.
    let before = supply.clone();
    assert_eq!(
        supply.record_issued(ROOT, Amount::MAX),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(
        supply.record_burned(ROOT, Amount::MAX),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(
        supply.record_credit(ROOT, Amount::MAX),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(supply, before);
    // A debit past `hosted` is not a rule's refusal: balances cannot give it.
    assert!(matches!(
        supply.record_debit(ROOT, amount(7)),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(supply, before);
}

#[test]
fn an_unregistered_asset_has_no_counters() {
    let mut supply = SupplyLedger::new();
    for result in [
        supply.record_issued(other_asset(), amount(1)),
        supply.record_burned(other_asset(), amount(1)),
        supply.record_credit(other_asset(), amount(1)),
        supply.record_debit(other_asset(), amount(1)),
    ] {
        assert!(matches!(result, Err(StateError::Invariant(_))));
    }
    assert!(supply.get(&other_asset()).is_none());
}

#[test]
fn the_subtotals_move_together_or_not_at_all() {
    let mut supply = SupplyLedger::new();
    supply
        .record_block_subtotals(amount(100), amount(7), amount(10))
        .unwrap();
    supply
        .record_block_subtotals(amount(100), amount(7), amount(10))
        .unwrap();
    let root = supply.get(&ROOT).unwrap().root.unwrap();
    assert_eq!(
        root,
        RootCounters {
            block_rewards: amount(200),
            burned_fees: amount(14),
            donations: amount(20)
        }
    );
    let before = supply.clone();
    // The third sum overflows after the first two would have fitted.
    assert_eq!(
        supply.record_block_subtotals(amount(1), amount(1), Amount::MAX),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(supply, before);
    // They are informational: no rule counter moved.
    let counters = supply.get(&ROOT).unwrap();
    assert_eq!(
        (counters.issued, counters.burned),
        (Amount::ZERO, Amount::ZERO)
    );
}

#[test]
fn the_subtotals_are_parts_of_their_counters() {
    let mut supply = SupplyLedger::new();
    supply.record_issued(ROOT, amount(100)).unwrap();
    supply.record_burned(ROOT, amount(10)).unwrap();
    supply
        .record_block_subtotals(amount(60), amount(10), amount(6))
        .unwrap();
    assert_eq!(supply.check_subtotals(), Ok(()));
    supply
        .record_block_subtotals(amount(60), amount(0), amount(0))
        .unwrap();
    assert!(supply.check_subtotals().is_err(), "rewards above issued");
    let mut supply = SupplyLedger::new();
    supply.record_issued(ROOT, amount(100)).unwrap();
    supply
        .record_block_subtotals(amount(10), amount(1), amount(0))
        .unwrap();
    assert!(
        supply.check_subtotals().is_err(),
        "burned fees above burned"
    );
    let mut supply = SupplyLedger::new();
    supply.record_issued(ROOT, amount(100)).unwrap();
    supply
        .record_block_subtotals(amount(10), amount(0), amount(11))
        .unwrap();
    assert!(supply.check_subtotals().is_err(), "donations above rewards");
}

#[test]
fn the_ledger_is_built_back_from_its_counters() {
    let root = SupplyCounters {
        issued: amount(5),
        burned: amount(1),
        migrated_out: Amount::ZERO,
        hosted: amount(4),
        root: Some(RootCounters::default()),
    };
    let other = SupplyCounters {
        root: None,
        ..SupplyCounters::default()
    };
    let rebuilt = SupplyLedger::from_counters([(ROOT, root), (other_asset(), other)]).unwrap();
    assert_eq!(rebuilt.get(&ROOT), Some(&root));
    assert_eq!(rebuilt.get(&other_asset()), Some(&other));
    assert_eq!(rebuilt.iter().count(), 2);
    assert_eq!(check_conservation(&rebuilt, 9), Ok(()));
    // ROOT is required and alone carries the subtotals; an asset is listed once.
    assert!(SupplyLedger::from_counters([(other_asset(), other)]).is_err());
    assert!(SupplyLedger::from_counters([(ROOT, other)]).is_err());
    assert!(SupplyLedger::from_counters([(ROOT, root), (other_asset(), root)]).is_err());
    assert!(SupplyLedger::from_counters([(ROOT, root), (ROOT, root)]).is_err());
}

#[test]
fn conservation_names_the_asset_and_the_height() {
    let counters = |hosted: u128| SupplyCounters {
        issued: amount(10),
        burned: amount(3),
        migrated_out: amount(2),
        hosted: amount(hosted),
        root: None,
    };
    let root = SupplyCounters {
        root: Some(RootCounters::default()),
        ..SupplyCounters::default()
    };
    let good = SupplyLedger::from_counters([(ROOT, root), (other_asset(), counters(5))]).unwrap();
    assert_eq!(check_conservation(&good, 7), Ok(()), "10 - 3 - 2 = 5");
    let bad = SupplyLedger::from_counters([(ROOT, root), (other_asset(), counters(6))]).unwrap();
    let Err(StateError::Conservation(error)) = check_conservation(&bad, 7) else {
        panic!("a violation");
    };
    assert_eq!(error.asset, other_asset());
    assert_eq!(error.height, 7);
    assert_eq!(error.hosted, amount(6));
    assert_eq!(error.expected, Some(amount(5)));
    assert_eq!(
        check_conservation(&bad, 7).unwrap_err().code(),
        Some("conservation_violation")
    );
    // More burned and exited than issued: nothing can be expected.
    let over = SupplyCounters {
        issued: amount(1),
        burned: amount(1),
        migrated_out: amount(1),
        hosted: Amount::ZERO,
        root: Some(RootCounters::default()),
    };
    let over = SupplyLedger::from_counters([(ROOT, over)]).unwrap();
    let Err(StateError::Conservation(error)) = check_conservation(&over, 3) else {
        panic!("a violation");
    };
    assert_eq!(error.expected, None);
    assert_eq!(error.asset, ROOT);
}

#[test]
fn the_balances_are_compared_with_hosted() {
    let accounts = AccountRepository::new();
    let mut supply = SupplyLedger::new();
    assert_eq!(check_hosted_matches_balances(&accounts, &supply), Ok(()));
    supply.record_credit(ROOT, amount(1)).unwrap();
    assert!(
        check_hosted_matches_balances(&accounts, &supply).is_err(),
        "hosted counts a unit that no account holds"
    );
}

// ---- I12: the counters of the stored chains -----------------------------------------------------------

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("a hex string")).expect("hex")
}

fn array32(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("32 bytes")
}

fn u128_of(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("u128")
}

fn json(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).expect("json")
}

fn i12_steps(chain: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(format!("{IDS}/I12.jsonl")).expect("I12");
    let mut longest: Vec<Value> = Vec::new();
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a JSON line");
        if record["op"] == "chain_replay" && record["input"]["chain"] == chain {
            let steps = record["output"]["steps"].as_array().expect("steps").clone();
            if steps.len() > longest.len() {
                longest = steps;
            }
        }
    }
    longest
}

fn counters_of(supply: &SupplyLedger) -> BTreeMap<&'static str, u128> {
    let root = supply.get(&ROOT).expect("ROOT");
    let subtotals = root.root.expect("subtotals");
    BTreeMap::from([
        ("issued", root.issued.units()),
        ("burned", root.burned.units()),
        ("migrated_out", root.migrated_out.units()),
        ("hosted", root.hosted.units()),
        ("block_rewards", subtotals.block_rewards.units()),
        ("burned_fees", subtotals.burned_fees.units()),
        ("donations", subtotals.donations.units()),
    ])
}

fn expect_step(supply: &SupplyLedger, step: &Value, context: &str) {
    for (name, value) in counters_of(supply) {
        assert_eq!(value, u128_of(&step["supply"][name]), "{context}: {name}");
    }
}

/// Replay the supply counters of a stored chain from its blocks.
fn replay_chain(name: &str) -> usize {
    let genesis = json(&format!("{IDS}/genesis/{name}.json"));
    let chain = json(&format!("{IDS}/chains/{name}.json"));
    let steps = i12_steps(name);
    assert!(!steps.is_empty(), "{name}: no chain_replay record");
    let config = &genesis["config"];
    let donations: Vec<(Address, u16)> = config["donations"]
        .as_array()
        .expect("donations")
        .iter()
        .map(|d| {
            (
                Address::from_bytes(array32(&d[0])),
                u16::try_from(d[1].as_u64().expect("bp")).expect("u16"),
            )
        })
        .collect();
    let rules = EconomicsRules::new(
        u16::try_from(config["fee_basis_points"].as_u64().expect("bp")).expect("u16"),
        donations,
    )
    .expect("loadable rules");

    // The genesis block issues the genesis supply to the funded accounts.
    let genesis_supply = amount(u128_of(&config["genesis_supply"]));
    let mut supply = SupplyLedger::new();
    supply.record_issued(ROOT, genesis_supply).unwrap();
    supply.record_credit(ROOT, genesis_supply).unwrap();
    check_conservation(&supply, 1).unwrap();
    expect_step(&supply, &steps[0], &format!("{name} height 1"));

    let blocks = chain["blocks"].as_array().expect("blocks");
    let rules_tx = TxRules::default();
    let mut replayed = 1;
    for (i, hex_block) in blocks.iter().enumerate() {
        let height = u32::try_from(i + 2).expect("height");
        let wire = bytes(hex_block);
        let block = decode_block(&wire, |v, _| v == 1, false).expect("a chain block");
        let transactions: Vec<Transaction<Operation>> = block
            .transactions
            .iter()
            .map(|t| Transaction::decode(t, &rules_tx).expect("a stored transaction"))
            .collect();
        let context = format!("{name} height {height}");

        // Block row 6: the header's total_fee is the sum of the fees.
        assert_eq!(
            total_fee(&transactions).unwrap().units(),
            block.header.total_fee,
            "{context}"
        );
        // The transactions: every fee leaves a balance, a burn leaves a balance and the supply.
        let mut fees = Vec::new();
        for transaction in &transactions {
            let fee = amount(transaction.unsigned().fee);
            supply.record_debit(ROOT, fee).unwrap();
            fees.push(fee);
            if let Operation::Burn(burn) = &transaction.unsigned().operation {
                assert_eq!(
                    burn.asset_id,
                    *ROOT.as_bytes(),
                    "{context}: only ROOT exists"
                );
                supply.record_debit(ROOT, amount(burn.amount)).unwrap();
                supply.record_burned(ROOT, amount(burn.amount)).unwrap();
            }
        }
        // The payout.
        let economics = block_economics(
            &rules,
            Address::from_bytes(block.header.producer),
            amount(block.header.reward),
            &fees,
        )
        .unwrap();
        assert_eq!(
            economics_hash(&economics.results()).unwrap(),
            block.header.economics_hash,
            "{context}: the header's economics hash"
        );
        let effects = payout_effects(&economics).unwrap();
        for (_, credit) in &effects.credits {
            supply.record_credit(ROOT, *credit).unwrap();
        }
        supply.record_issued(ROOT, effects.issued).unwrap();
        supply.record_burned(ROOT, effects.burned).unwrap();
        supply
            .record_block_subtotals(effects.issued, effects.burned, effects.donated)
            .unwrap();
        check_conservation(&supply, height).unwrap();
        supply.check_subtotals().unwrap();

        if let Some(step) = steps.get(i + 1) {
            expect_step(&supply, step, &context);
            replayed += 1;
        }
    }
    assert_eq!(
        replayed,
        steps.len(),
        "{name}: every step of the record was compared"
    );
    replayed
}

#[test]
fn i12_the_counters_of_every_stored_chain_equal_the_reference() {
    let mut total = 0;
    for name in ["tour", "donations", "gaps", "devnet-53"] {
        total += replay_chain(name);
    }
    println!("I12 supply steps compared: {total}");
    assert!(total >= 40);
}

// ---- P-ID6: random block sequences with reverts ----------------------------------------------------------

/// Balances next to the counters: what the ledger keeps, without the other records.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Model {
    balances: BTreeMap<Address, u128>,
    supply: SupplyLedger,
    /// Σ rewards, Σ burned fees, Σ BURN amounts, Σ donation payouts: kept apart to restate the
    /// definitions of `issued` and `burned` from the blocks alone.
    rewards: u128,
    burned_fees: u128,
    burns: u128,
    donations: u128,
    genesis: u128,
}

impl Model {
    fn new(funded: &[(u8, u128)]) -> Model {
        let mut model = Model {
            balances: BTreeMap::new(),
            supply: SupplyLedger::new(),
            rewards: 0,
            burned_fees: 0,
            burns: 0,
            donations: 0,
            genesis: 0,
        };
        for (who, units) in funded {
            model.credit(address(*who), *units);
            model.genesis += units;
            model.supply.record_issued(ROOT, amount(*units)).unwrap();
        }
        model
    }

    fn credit(&mut self, who: Address, units: u128) {
        if units == 0 {
            return;
        }
        *self.balances.entry(who).or_insert(0) += units;
        self.supply.record_credit(ROOT, amount(units)).unwrap();
    }

    /// Debit `units`, or `false` (an insufficient balance) with nothing changed.
    fn debit(&mut self, who: Address, units: u128) -> bool {
        if units == 0 {
            return true;
        }
        match self.balances.get_mut(&who) {
            Some(balance) if *balance >= units => {
                *balance -= units;
                if *balance == 0 {
                    self.balances.remove(&who);
                }
                self.supply.record_debit(ROOT, amount(units)).unwrap();
                true
            }
            _ => false,
        }
    }

    fn held(&self) -> u128 {
        self.balances.values().sum()
    }

    fn check(&self, height: u32) {
        check_conservation(&self.supply, height).unwrap();
        self.supply.check_subtotals().unwrap();
        let root = self.supply.get(&ROOT).unwrap();
        // hosted is accumulated apart from the balances and agrees with them.
        assert_eq!(root.hosted.units(), self.held());
        // issued and burned are what the blocks say they are.
        assert_eq!(root.issued.units(), self.genesis + self.rewards);
        assert_eq!(root.burned.units(), self.burned_fees + self.burns);
        let subtotals = root.root.unwrap();
        assert_eq!(subtotals.block_rewards.units(), self.rewards);
        assert_eq!(subtotals.burned_fees.units(), self.burned_fees);
        assert_eq!(subtotals.donations.units(), self.donations);
        // S is what the vote threshold reads.
        assert_eq!(
            self.supply.root_supply().unwrap().units(),
            self.genesis + self.rewards - self.burned_fees - self.burns
        );
    }
}

#[derive(Debug, Clone)]
enum Action {
    Transfer { to: u8, units: u128 },
    Burn { units: u128 },
}

#[derive(Debug, Clone)]
struct BlockSpec {
    producer: u8,
    reward: u128,
    /// (sender, fee, action)
    transactions: Vec<(u8, u128, Action)>,
    /// Revert this many blocks after applying it (0: keep).
    revert: usize,
}

const TIERS: [u128; 5] = [
    1_800_000_000_000_000_000,
    1_900_000_000_000_000_000,
    2_000_000_000_000_000_000,
    2_100_000_000_000_000_000,
    2_200_000_000_000_000_000,
];

fn block_spec() -> impl Strategy<Value = BlockSpec> {
    let who = 1u8..8;
    let action = prop_oneof![
        (who.clone(), 0u128..2_000_000_000_000_000_000u128)
            .prop_map(|(to, units)| Action::Transfer { to, units }),
        (1u128..500_000_000_000_000_000u128).prop_map(|units| Action::Burn { units }),
    ];
    let transaction = (who.clone(), 0u128..40_000_000_000_000u128, action);
    (
        who,
        prop_oneof![
            Just(TIERS[0]),
            Just(TIERS[1]),
            Just(TIERS[2]),
            Just(TIERS[3]),
            Just(TIERS[4]),
        ],
        prop::collection::vec(transaction, 0..6),
        prop_oneof![5 => Just(0usize), 1 => 1usize..3],
    )
        .prop_map(|(producer, reward, transactions, revert)| BlockSpec {
            producer,
            reward,
            transactions,
            revert,
        })
}

fn donation_rules() -> EconomicsRules {
    EconomicsRules::new(9_000, vec![(address(0xd1), 500), (address(0xd2), 500)]).unwrap()
}

/// Apply a block to the model: a transaction that cannot pay is left out of the block (a
/// producer does not include it), the rest are applied in order, then the payout.
fn apply_block(model: &mut Model, spec: &BlockSpec, rules: &EconomicsRules) {
    let mut fees = Vec::new();
    for (sender, fee, action) in &spec.transactions {
        let sender = address(*sender);
        let mut trial = model.clone();
        let ok = trial.debit(sender, *fee)
            && match action {
                Action::Transfer { to, units } => {
                    let paid = trial.debit(sender, *units);
                    if paid {
                        trial.credit(address(*to), *units);
                    }
                    paid
                }
                Action::Burn { units } => {
                    let paid = trial.debit(sender, *units);
                    if paid {
                        trial.supply.record_burned(ROOT, amount(*units)).unwrap();
                        trial.burns += units;
                    }
                    paid
                }
            };
        if ok {
            *model = trial;
            fees.push(amount(*fee));
        }
    }
    let economics =
        block_economics(rules, address(spec.producer), amount(spec.reward), &fees).unwrap();
    let effects = payout_effects(&economics).unwrap();
    for (who, credit) in &effects.credits {
        model.credit(*who, credit.units());
    }
    model.supply.record_issued(ROOT, effects.issued).unwrap();
    model.supply.record_burned(ROOT, effects.burned).unwrap();
    model
        .supply
        .record_block_subtotals(effects.issued, effects.burned, effects.donated)
        .unwrap();
    model.rewards += effects.issued.units();
    model.burned_fees += effects.burned.units();
    model.donations += effects.donated.units();
}

fn funded() -> Vec<(u8, u128)> {
    (1u8..8)
        .map(|who| (who, 5_000_000_000_000_000_000u128 * u128::from(who)))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn p_id6_conservation_holds_after_every_block_and_every_revert(
        blocks in prop::collection::vec(block_spec(), 1..14)
    ) {
        let rules = donation_rules();
        let mut model = Model::new(&funded());
        model.check(1);
        let mut history: Vec<Model> = vec![model.clone()];
        for spec in &blocks {
            apply_block(&mut model, spec, &rules);
            let height = u32::try_from(history.len() + 1).unwrap();
            model.check(height);
            history.push(model.clone());
            // A revert takes the state back to the one before the block, counters included.
            for _ in 0..spec.revert {
                if history.len() > 1 {
                    history.pop();
                    model = history.last().unwrap().clone();
                    let height = u32::try_from(history.len()).unwrap();
                    model.check(height);
                }
            }
        }
    }
}

// ---- the fault test ----------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Fault {
    /// Units appear in a balance that no counter accounts for.
    Credit,
    /// Units are issued that no balance receives.
    Issue,
    /// Units are burned that no balance loses.
    Burn,
}

/// Run `blocks` blocks of the model, injecting `fault` at the end of block `at`; stop at the first
/// block after which the conservation check fails and return its height.
fn run_with_fault(blocks: u32, at: u32, fault: Fault) -> Option<u32> {
    let rules = donation_rules();
    let mut model = Model::new(&funded());
    for index in 0..blocks {
        let height = index + 2;
        let spec = BlockSpec {
            producer: u8::try_from(index % 7 + 1).unwrap(),
            reward: TIERS[usize::try_from(index % 5).unwrap()],
            transactions: vec![(
                2,
                1_000_001,
                Action::Burn {
                    units: 20_000_000_000_000_000,
                },
            )],
            revert: 0,
        };
        apply_block(&mut model, &spec, &rules);
        if height == at {
            match fault {
                Fault::Credit => model.supply.record_credit(ROOT, amount(1)).unwrap(),
                Fault::Issue => model.supply.record_issued(ROOT, amount(1)).unwrap(),
                Fault::Burn => model.supply.record_burned(ROOT, amount(1)).unwrap(),
            }
        }
        if let Err(StateError::Conservation(error)) = check_conservation(&model.supply, height) {
            assert_eq!(error.asset, ROOT);
            assert_eq!(error.height, height);
            return Some(height);
        }
    }
    None
}

#[test]
fn the_fault_test_stops_at_the_injected_block() {
    for fault in [Fault::Credit, Fault::Issue, Fault::Burn] {
        for at in [2, 3, 7, 12] {
            assert_eq!(run_with_fault(12, at, fault), Some(at), "{fault:?} at {at}");
        }
        assert_eq!(run_with_fault(12, 99, fault), None, "no fault, no stop");
    }
}

#[test]
fn a_ghost_credit_is_also_found_by_the_independent_accounting() {
    // The model's balances are the independent accounting: hosted exceeds them by the ghost.
    let rules = donation_rules();
    let mut model = Model::new(&funded());
    let spec = BlockSpec {
        producer: 1,
        reward: TIERS[0],
        transactions: vec![],
        revert: 0,
    };
    apply_block(&mut model, &spec, &rules);
    assert_eq!(
        model.supply.get(&ROOT).unwrap().hosted.units(),
        model.held()
    );
    model.supply.record_credit(ROOT, amount(1)).unwrap();
    assert_ne!(
        model.supply.get(&ROOT).unwrap().hosted.units(),
        model.held()
    );
}
