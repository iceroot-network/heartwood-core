//! P-ID7 through the ledger: the incremental vote weights, with the voters above the supply
//! threshold taken out by the snapshot rule, equal the specification's function of the accounts
//! alone, after random credits, debits and votes, a moving supply, and reverts across round
//! boundaries (an undo scope opened after a snapshot and restored before the next).
//!
//! The test drives the real ledger (`credit`, `debit`, `modify_account`, `insert_validator`, the
//! undo scopes) and the incremental weights of the accounts module, which other state modules
//! write. It is ignored until those exist on the branch it runs on; the snapshot rule itself is
//! tested against a model in `dpos::snapshot`. Run it with `cargo test -p heartwood-state --test
//! id2k_weights_ledger -- --ignored`.

use std::collections::BTreeMap;

use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, Name, SchemeId};
use heartwood_state::Ledger;
use heartwood_state::accounts::{VoteEntry, VoteWeightRules};
use heartwood_state::dpos::{rank_validators, take_snapshot, threshold_of};
use heartwood_state::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const LABELS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

fn name(label: &str) -> Name {
    Name::from_bytes(label.as_bytes()).unwrap()
}

fn key(byte: u8) -> KeyRecord {
    let mut bytes = vec![byte; 1952];
    bytes[40] = 1;
    KeyRecord {
        key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
        since: 1,
    }
}

fn validator_record(index: usize) -> ValidatorRecord {
    let byte = u8::try_from(200 + index).unwrap();
    ValidatorRecord {
        account: Address::from_bytes([byte; 32]),
        name: name(LABELS[index]),
        keys: ValidatorKeys {
            consensus: key(byte),
            node: key(byte.wrapping_add(50)),
            pending_consensus: None,
        },
        status: ValidatorStatus::Active,
        resigned: 0,
        terms: None,
        registered: 1,
        production: Default::default(),
    }
}

fn random_vote(rng: &mut Rng) -> Vec<VoteEntry> {
    let count = 1 + usize::try_from(rng.below(LABELS.len() as u64)).unwrap();
    let mut left = 10_000u16;
    (0..count)
        .map(|i| {
            let share = if i + 1 == count {
                left
            } else {
                let most = left - u16::try_from(count - i - 1).unwrap();
                1 + u16::try_from(rng.below(u64::from(most))).unwrap()
            };
            left -= share;
            VoteEntry {
                validator: name(LABELS[i]),
                basis_points: share,
            }
        })
        .collect()
}

/// The specification's weights: a function of the accounts and the supply only.
fn from_scratch(ledger: &Ledger, threshold: Amount) -> BTreeMap<Name, Amount> {
    let mut weights: BTreeMap<Name, Amount> = BTreeMap::new();
    for (address, account) in ledger.accounts().iter() {
        let Some(vote) = account.vote() else { continue };
        if ledger
            .validators()
            .get(address)
            .is_some_and(|v| v.status != ValidatorStatus::ResignedPermanently)
        {
            continue;
        }
        let balance = account.balance(AssetId::ROOT);
        if balance > threshold {
            continue;
        }
        let mut shares: Vec<u128> = vote
            .iter()
            .map(|e| {
                balance
                    .mul_basis_points(u32::from(e.basis_points))
                    .unwrap()
                    .units()
            })
            .collect();
        let rest = balance.units() - shares.iter().sum::<u128>();
        for share in shares.iter_mut().take(usize::try_from(rest).unwrap()) {
            *share += 1;
        }
        for (entry, share) in vote.iter().zip(shares) {
            if share > 0 {
                let weight = weights
                    .entry(entry.validator.clone())
                    .or_insert(Amount::ZERO);
                *weight = weight.checked_add(Amount::new(share)).unwrap();
            }
        }
    }
    weights
}

#[test]
fn the_snapshot_of_the_ledger_equals_the_function_of_the_accounts() {
    let rules = VoteWeightRules {
        supply_threshold_basis_points: 500,
    };
    let mut snapshots = 0u32;
    for case in 0..2_000u64 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (case + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut ledger = Ledger::new();
        for index in 0..LABELS.len() {
            ledger.insert_validator(validator_record(index)).unwrap();
        }
        for step in 0..20 {
            ledger.begin_scope();
            for _ in 0..1 + rng.below(4) {
                let address = Address::from_bytes([1 + u8::try_from(rng.below(10)).unwrap(); 32]);
                match rng.below(3) {
                    0 => {
                        let amount =
                            u128::from(rng.below(1 << 30)) * u128::from(rng.below(1 << 10) + 1);
                        ledger
                            .record_issued(AssetId::ROOT, Amount::new(amount))
                            .unwrap();
                        ledger
                            .credit(address, AssetId::ROOT, Amount::new(amount))
                            .unwrap();
                    }
                    1 => {
                        let balance = ledger
                            .account(&address)
                            .map(|a| a.balance(AssetId::ROOT).units())
                            .unwrap_or(0);
                        let amount = balance.min(u128::from(rng.below(1 << 20)));
                        if amount > 0 {
                            ledger
                                .debit(address, AssetId::ROOT, Amount::new(amount))
                                .unwrap();
                            ledger
                                .record_burned(AssetId::ROOT, Amount::new(amount))
                                .unwrap();
                        }
                    }
                    _ => {
                        let vote = (rng.below(4) != 0).then(|| random_vote(&mut rng));
                        ledger
                            .modify_account(address, |account| {
                                account.set_vote(vote);
                                Ok(())
                            })
                            .unwrap();
                    }
                }
            }
            let block = ledger.end_scope();
            if step % 4 == 3 {
                let supply = ledger.supply().root_supply().unwrap();
                let threshold = threshold_of(supply, 500).unwrap();
                let snapshot = take_snapshot(&ledger, &rules).unwrap();
                assert_eq!(snapshot.threshold, threshold);
                assert_eq!(
                    snapshot.weights,
                    from_scratch(&ledger, threshold),
                    "case {case} step {step}"
                );
                let ranked = rank_validators(&ledger, &rules).unwrap();
                assert_eq!(ranked.len(), LABELS.len());
                snapshots += 1;
            } else if step % 7 == 6 {
                // Revert the block, and the state of the last boundary is back.
                ledger.restore(&block).unwrap();
                let supply = ledger.supply().root_supply().unwrap();
                let threshold = threshold_of(supply, 500).unwrap();
                let snapshot = take_snapshot(&ledger, &rules).unwrap();
                assert_eq!(
                    snapshot.weights,
                    from_scratch(&ledger, threshold),
                    "case {case} revert {step}"
                );
                snapshots += 1;
            }
        }
    }
    assert!(snapshots >= 14_000, "{snapshots} snapshots");
}
