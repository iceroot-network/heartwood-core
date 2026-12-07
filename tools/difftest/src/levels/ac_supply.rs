//! ROOT's supply counters recomputed from the chain itself, for a live corpus whose model has no
//! genesis.
//!
//! The corpus collector funds each sender of a replayed transaction in the model's `setup`, and
//! the model's replay has no block rewards, so the model's ROOT `issued`, `burned` and `hosted` are
//! not a supply. The judge therefore checks ROOT's counters, as `/asset` answers them, against the
//! recomputation the spec defines from what the chain holds: the genesis issuance, each block's
//! `reward`, each transaction's `fee` and each ROOT `BURN`. The recomputation is [`Supply::recompute`];
//! the collector writes the record it reads ([`Supply::to_json`], `corpus.json` under `supply`) and
//! the judge reads it back ([`Supply::from_json`]).
//!
//! The rules are those of `docs/spec/economics.md`:
//! - "Supply counters": `issued(ROOT)` is the genesis issuance plus each block's full `reward`;
//!   `burned(ROOT)` is each block's `burned_fees`, each withheld share and each ROOT `BURN` amount;
//!   `hosted = issued - burned - migrated_out`, with `migrated_out` 0 for ROOT.
//! - "Fee burn and the producer's payout": `burned(tx) = floor(fee x feeBasisPoints / 10,000)` for
//!   each transaction on its own, `burned_fees` the sum over a block, `total_fee` the sum of the
//!   transactions' fees, and `forger_payout = reward - donations - withheld + total_fee -
//!   burned_fees`, where `withheld` is `reward - donations` for a block whose producer's rewards are
//!   withheld and 0 for every other block.

use serde_json::{Value, json};

use crate::live_id::run::Res;

/// `feeBasisPoints`: the burned part of every fee, 90 % (`economics.md`, "Fee burn and the
/// producer's payout").
pub const FEE_BASIS_POINTS: u128 = 9_000;

/// The line the collector writes under `limits` of a corpus whose senders are funded; a corpus that
/// carries it is a funded corpus, the ones written before the `funded` member existed included.
pub const FUNDED_LIMIT: &str =
    "ROOT balances are not compared: the senders are funded, not replayed from the genesis block";

/// What one block adds to the supply record, as the chain's views state it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockSupply {
    /// The block's height.
    pub height: u32,
    /// The header's `reward`.
    pub reward: u128,
    /// The header's `total_fee`.
    pub total_fee: u128,
    /// The fee of each transaction of the block, in block order (every type, replayed or not).
    pub tx_fees: Vec<u128>,
    /// The amount of each ROOT `BURN` of the block.
    pub root_burns: Vec<u128>,
    /// The sum of the block-level transaction's donations, when the record has it.
    pub donations: Option<u128>,
    /// The header's `forger_payout`, when the record has it.
    pub forger_payout: Option<u128>,
    /// The header's `burned_fees`, when the record has it.
    pub burned_fees: Option<u128>,
}

/// What the chain holds that the ROOT counters follow from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supply {
    /// `feeBasisPoints`.
    pub fee_basis_points: u128,
    /// The sum of the genesis block's ROOT issuance.
    pub genesis_issue: u128,
    /// The blocks, by height.
    pub blocks: Vec<BlockSupply>,
}

impl Default for Supply {
    fn default() -> Supply {
        Supply {
            fee_basis_points: FEE_BASIS_POINTS,
            genesis_issue: 0,
            blocks: Vec::new(),
        }
    }
}

/// The ROOT counters the spec gives, and what did not add up on the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expected {
    /// `issued(ROOT)`.
    pub issued: u128,
    /// `burned(ROOT)`.
    pub burned: u128,
    /// `hosted(ROOT)`, `issued - burned` (nothing migrates out of ROOT).
    pub hosted: u128,
    /// The records that contradict the spec's own relations, one line each.
    pub problems: Vec<String>,
    /// What the record does not hold, said once.
    pub notes: Vec<String>,
}

fn text(value: u128) -> Value {
    Value::String(value.to_string())
}

/// An amount the API writes as a decimal string (or a small JSON number); `what` names it in the
/// error.
pub fn amount(value: Option<&Value>, what: &str) -> Res<u128> {
    match value {
        Some(Value::String(s)) => s.parse().map_err(|_| format!("{what}: {s:?} is no amount")),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| format!("{what}: {n} is no amount")),
        _ => Err(format!("{what}: no amount")),
    }
}

fn optional(value: Option<&Value>, what: &str) -> Res<Option<u128>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        some => amount(some, what).map(Some),
    }
}

fn list(value: Option<&Value>, what: &str) -> Res<Vec<u128>> {
    value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{what}: no list"))?
        .iter()
        .map(|v| amount(Some(v), what))
        .collect()
}

impl Supply {
    /// The record as `corpus.json` holds it.
    pub fn to_json(&self) -> Value {
        let blocks: Vec<Value> = self
            .blocks
            .iter()
            .map(|b| {
                let mut out = json!({
                    "height": b.height,
                    "reward": text(b.reward),
                    "total_fee": text(b.total_fee),
                    "tx_fees": b.tx_fees.iter().map(|f| text(*f)).collect::<Vec<_>>(),
                    "root_burns": b.root_burns.iter().map(|f| text(*f)).collect::<Vec<_>>(),
                });
                for (name, value) in [
                    ("donations", b.donations),
                    ("forger_payout", b.forger_payout),
                    ("burned_fees", b.burned_fees),
                ] {
                    if let Some(v) = value {
                        out[name] = text(v);
                    }
                }
                out
            })
            .collect();
        json!({
            "fee_basis_points": text(self.fee_basis_points),
            "genesis_issue": text(self.genesis_issue),
            "blocks": blocks,
        })
    }

    /// Read the record back; an error for a member that is missing or is no amount.
    pub fn from_json(value: &Value) -> Res<Supply> {
        let blocks = value
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("supply: no blocks")?
            .iter()
            .map(|b| {
                let height = b
                    .get("height")
                    .and_then(Value::as_u64)
                    .and_then(|h| u32::try_from(h).ok())
                    .ok_or("supply: a block has no height")?;
                let at = |name: &str| format!("supply, height {height}, {name}");
                Ok(BlockSupply {
                    height,
                    reward: amount(b.get("reward"), &at("reward"))?,
                    total_fee: amount(b.get("total_fee"), &at("total_fee"))?,
                    tx_fees: list(b.get("tx_fees"), &at("tx_fees"))?,
                    root_burns: list(b.get("root_burns"), &at("root_burns"))?,
                    donations: optional(b.get("donations"), &at("donations"))?,
                    forger_payout: optional(b.get("forger_payout"), &at("forger_payout"))?,
                    burned_fees: optional(b.get("burned_fees"), &at("burned_fees"))?,
                })
            })
            .collect::<Res<Vec<_>>>()?;
        Ok(Supply {
            fee_basis_points: optional(value.get("fee_basis_points"), "supply, fee_basis_points")?
                .unwrap_or(FEE_BASIS_POINTS),
            genesis_issue: amount(value.get("genesis_issue"), "supply, genesis_issue")?,
            blocks,
        })
    }

    /// ROOT's counters by the rules of `economics.md`, from the record alone.
    pub fn recompute(&self) -> Expected {
        let mut out = Expected::default();
        let mut issued = Some(self.genesis_issue);
        let mut burned = Some(0_u128);
        let mut unrecorded = false;
        for b in &self.blocks {
            let h = b.height;
            issued = issued.and_then(|i| i.checked_add(b.reward));
            // burned(tx) = floor(fee x feeBasisPoints / 10,000), each term on its own.
            let mut burned_fees = Some(0_u128);
            let mut fees = Some(0_u128);
            for fee in &b.tx_fees {
                fees = fees.and_then(|s| s.checked_add(*fee));
                let part = fee.checked_mul(self.fee_basis_points).map(|p| p / 10_000);
                burned_fees = burned_fees.zip(part).and_then(|(s, p)| s.checked_add(p));
            }
            let (Some(burned_fees), Some(fees)) = (burned_fees, fees) else {
                out.problems.push(format!(
                    "height {h}: the fees of the block overflow 128 bits"
                ));
                continue;
            };
            if fees != b.total_fee {
                out.problems.push(format!(
                    "height {h}: the transactions' fees sum to {fees}, the header's total_fee is {} (economics.md: total_fee is the sum of the fees)",
                    b.total_fee
                ));
            }
            if let Some(header) = b.burned_fees
                && header != burned_fees
            {
                out.problems.push(format!(
                    "height {h}: the header's burned_fees is {header}, the floors of {} basis points of the fees sum to {burned_fees}",
                    self.fee_basis_points
                ));
            }
            // withheld: the producer's share of the reward, burned instead of credited.
            let withheld = match (b.donations, b.forger_payout) {
                (Some(donations), Some(payout)) => {
                    let paid = i128::try_from(payout).ok();
                    let expected = i128::try_from(b.reward)
                        .ok()
                        .zip(i128::try_from(donations).ok())
                        .zip(i128::try_from(burned_fees).ok())
                        .zip(i128::try_from(fees).ok())
                        .map(|(((r, d), bf), f)| r - d + f - bf);
                    let share = i128::try_from(b.reward)
                        .ok()
                        .zip(i128::try_from(donations).ok())
                        .map(|(r, d)| r - d);
                    match (paid, expected, share) {
                        (Some(p), Some(e), _) if p == e => 0,
                        (Some(p), Some(e), Some(s)) if s > 0 && e - p == s => {
                            u128::try_from(s).unwrap_or(0)
                        }
                        _ => {
                            out.problems.push(format!(
                                "height {h}: the header's forger_payout {payout} is neither reward - donations + total_fee - burned_fees nor the same less the withheld share"
                            ));
                            0
                        }
                    }
                }
                _ => {
                    unrecorded = true;
                    0
                }
            };
            let burns = b
                .root_burns
                .iter()
                .try_fold(0_u128, |s, v| s.checked_add(*v));
            burned = burned
                .zip(burns)
                .and_then(|(s, v)| s.checked_add(v))
                .and_then(|s| s.checked_add(burned_fees))
                .and_then(|s| s.checked_add(withheld));
        }
        if unrecorded {
            out.notes.push(
                "the record holds no donations or forger_payout for some block: no withheld share is taken into account (a network that does not enforce finality has none)"
                    .to_owned(),
            );
        }
        let (Some(issued), Some(burned)) = (issued, burned) else {
            out.problems.push("a counter overflows 128 bits".to_owned());
            return out;
        };
        out.issued = issued;
        out.burned = burned;
        match issued.checked_sub(burned) {
            Some(hosted) => out.hosted = hosted,
            None => out.problems.push(format!(
                "burned {burned} is above issued {issued}: hosted would be negative"
            )),
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example of `economics.md` ("Example: the counters over one block"): the
    /// genesis issue of the development network, a block of reward 1.9 ROOT with two transactions
    /// of the fees 1,000,001 and 1,000,001 (together 2,000,002, burned 1,800,000) and a `BURN`
    /// of 0.02 ROOT with no fee.
    fn example() -> Supply {
        Supply {
            fee_basis_points: FEE_BASIS_POINTS,
            genesis_issue: 100_000_000_000_000_000_000_000_000,
            blocks: vec![BlockSupply {
                height: 2,
                reward: 1_900_000_000_000_000_000,
                total_fee: 2_000_002,
                tx_fees: vec![1_000_001, 1_000_001, 0],
                root_burns: vec![20_000_000_000_000_000],
                donations: Some(190_000_000_000_000_000),
                forger_payout: Some(1_710_000_000_000_000_000 + 2_000_002 - 1_800_000),
                burned_fees: Some(1_800_000),
            }],
        }
    }

    #[test]
    fn the_counters_of_the_spec_s_worked_example_come_out_of_the_record() {
        let e = example().recompute();
        assert_eq!(e.problems, Vec::<String>::new());
        assert_eq!(e.issued, 100_000_001_900_000_000_000_000_000);
        assert_eq!(e.burned, 20_000_000_001_800_000);
        assert_eq!(e.hosted, 100_000_001_879_999_999_998_200_000);
        assert!(e.notes.is_empty());
    }

    #[test]
    fn each_fee_is_floored_on_its_own_not_the_sum() {
        // 3 x 1 unit: each term floors to 0, the sum 3 would give 2.
        let s = Supply {
            fee_basis_points: FEE_BASIS_POINTS,
            genesis_issue: 10,
            blocks: vec![BlockSupply {
                height: 2,
                total_fee: 3,
                tx_fees: vec![1, 1, 1],
                ..BlockSupply::default()
            }],
        };
        let e = s.recompute();
        assert_eq!(e.burned, 0);
        assert_eq!(e.hosted, 10);
    }

    #[test]
    fn a_withheld_block_burns_the_producer_s_share_of_the_reward() {
        let mut s = example();
        let b = &mut s.blocks[0];
        b.root_burns.clear();
        // forger_payout = total_fee - burned_fees: the reward less the donations is withheld.
        b.forger_payout = Some(2_000_002 - 1_800_000);
        let e = s.recompute();
        assert_eq!(e.problems, Vec::<String>::new());
        assert_eq!(e.burned, 1_800_000 + 1_710_000_000_000_000_000);
    }

    #[test]
    fn a_record_that_contradicts_the_spec_s_relations_is_named() {
        let mut s = example();
        s.blocks[0].total_fee = 2_000_003;
        s.blocks[0].burned_fees = Some(1_800_001);
        s.blocks[0].forger_payout = Some(5);
        let e = s.recompute();
        assert_eq!(e.problems.len(), 3, "{:?}", e.problems);
        assert!(e.problems[0].contains("total_fee"));
        assert!(e.problems[1].contains("burned_fees"));
        assert!(e.problems[2].contains("forger_payout"));
    }

    #[test]
    fn a_record_without_donations_says_so_once_and_takes_no_withheld_share() {
        let mut s = example();
        s.blocks[0].donations = None;
        s.blocks[0].forger_payout = None;
        s.blocks.push(BlockSupply {
            height: 3,
            reward: 5,
            ..BlockSupply::default()
        });
        let e = s.recompute();
        assert_eq!(e.notes.len(), 1);
        assert_eq!(e.burned, 20_000_000_001_800_000);
        assert_eq!(e.issued, 100_000_001_900_000_000_000_000_005);
    }

    #[test]
    fn the_record_survives_the_json_round_trip() {
        let s = example();
        assert_eq!(Supply::from_json(&s.to_json()).unwrap(), s);
        let mut bare = s.clone();
        bare.blocks[0].donations = None;
        bare.blocks[0].forger_payout = None;
        bare.blocks[0].burned_fees = None;
        assert_eq!(Supply::from_json(&bare.to_json()).unwrap(), bare);
        assert!(Supply::from_json(&json!({ "blocks": [] })).is_err());
        assert!(
            Supply::from_json(&json!({ "genesis_issue": "1", "blocks": [ { "height": 2 } ] }))
                .is_err()
        );
    }
}
