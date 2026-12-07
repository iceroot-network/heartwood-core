//! The previous release's side of a scenario: the request the wrapper's `n1.replay` takes, and the
//! chain it answers with, read into the common form of [`crate::n1::projection`].
//!
//! The wrapper writes the setup prefix itself (funding, vote withdrawals, key updates, account
//! rotations) and appends the intents as steps of its recipe at the heights this module computes
//! from the scenario's ID heights ([`crate::n1::mapping::pq_height`]).

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};

use super::Res;
use super::mapping::{self, pq_validator_label};
use super::oracle::Oracle;
use super::projection::{Account, Chain, Height, Round, Status, Validator};
use super::scenario::{Intent, Kind, Scenario, Tier, UpdateRole, Verdict, validator_position};

/// The previous release's label of a role.
pub fn label_of(role: &str) -> String {
    match validator_position(role) {
        Some(position) => pq_validator_label(position),
        None if role == "funder" => "genesis-1".to_owned(),
        None => role.to_owned(),
    }
}

/// Everything a request needs, and what the answer is read against.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The arguments of `n1.replay`.
    pub args: Value,
    /// The previous chain's height of ID height 2: the baseline of the balances.
    pub baseline: u32,
    /// The previous chain's heights that are dumped, in order.
    pub dumps: Vec<u32>,
    /// Intents the previous release has no counterpart for (skipped).
    pub skipped: Vec<usize>,
}

/// The step of one intent, `None` when the previous release has nothing to do for it.
pub fn spec_of(intent: &Intent) -> Option<Value> {
    if intent.pq == Verdict::Absent {
        return None;
    }
    let sender = label_of(&intent.sender);
    let (kind, asset) = match &intent.kind {
        Kind::Transfer { to } => (
            "transfer",
            json!({"recipients": to.iter().map(|(r, a)| json!([label_of(r), a.to_string()])).collect::<Vec<_>>()}),
        ),
        Kind::Burn { amount } => ("burn", json!({"amount": amount.to_string()})),
        Kind::Vote { votes } => (
            "vote",
            json!({"votes": votes.iter().map(|(r, p)| json!([label_of(r), p.to_string()])).collect::<Vec<_>>()}),
        ),
        Kind::Rotate => (
            "rotate",
            json!({"target": "account", "scheme": "ml-dsa-65"}),
        ),
        Kind::Update { role } => (
            "validatorUpdate",
            match role {
                UpdateRole::Consensus => json!({"role": "consensus"}),
                UpdateRole::Node => json!({"role": "node", "scheme": "ml-dsa-65"}),
            },
        ),
        Kind::Resign { permanent } => (
            "validatorResignation",
            json!({"resignationType": u8::from(*permanent)}),
        ),
        Kind::Multisig { threshold, members } => (
            "multisigRegister",
            json!({"threshold": threshold, "members": members}),
        ),
        Kind::Register { name } => (
            "validatorRegistration",
            json!({"username": name.clone().unwrap_or_default(), "consensusScheme": "ml-dsa-65", "nodeScheme": "ml-dsa-65"}),
        ),
        Kind::NameRegister { .. }
        | Kind::ShareDeclare { .. }
        | Kind::Raw { .. }
        | Kind::Missed { .. } => return None,
    };
    let mut spec =
        json!({"kind": kind, "sender": sender, "asset": asset, "fee": intent.pq_fee().to_string()});
    if let Verdict::Refused(code) = &intent.pq {
        spec["refused"] = json!(code);
        if !intent.because.is_empty() {
            spec["because"] = json!(intent.because);
        }
    }
    Some(spec)
}

/// The request for a scenario.
pub fn plan(scenario: &Scenario) -> Res<Plan> {
    let ladder = scenario.tier == Tier::Ladder;
    let at = |h: u32| mapping::pq_height(h, ladder);
    let mut steps: Vec<Value> = Vec::new();
    let mut skipped = Vec::new();
    let mut dumps: BTreeSet<u32> = BTreeSet::new();
    let mut index = 0;
    while index < scenario.intents.len() {
        let height = scenario.intents[index].at;
        let mut build = Vec::new();
        while index < scenario.intents.len() && scenario.intents[index].at == height {
            let intent = &scenario.intents[index];
            match (&intent.kind, spec_of(intent)) {
                (
                    Kind::Missed {
                        validator,
                        from,
                        to,
                    },
                    _,
                ) => {
                    let position = validator_position(validator).ok_or("a missed validator")?;
                    steps.push(json!({
                        "step": "missed", "validator": pq_validator_label(position),
                        "fromHeight": at(*from), "toHeight": at(*to),
                    }));
                    // The round rows of the previous release read the missed slots from a dump at every
                    // height of the rounds the window touches.
                    for h in at(*from)..=at(*to) {
                        dumps.insert(h);
                    }
                }
                (_, Some(spec)) => build.push(spec),
                (_, None) => skipped.push(intent.index),
            }
            index += 1;
        }
        if !build.is_empty() {
            steps.push(json!({"step": "transactions", "height": at(height), "build": build}));
        }
        // The height is read whether or not the previous release has a step there (an operation it
        // does not have leaves its chain alone, and the balances are still compared).
        dumps.insert(at(height));
    }
    let baseline = at(2);
    dumps.insert(baseline);
    dumps.insert(2);
    let last_round = if ladder { 5 } else { scenario.rounds + 2 };
    for round in 1..=last_round {
        dumps.insert(mapping::round_last(round));
    }
    let ladder_args = if ladder {
        json!({"activation": 54, "blockScheme": 160, "multisig": 160, "sunset": 213})
    } else {
        json!({"activation": 54})
    };
    // Behind the block scheme a genesis validator's account key is still of the classical scheme,
    // which the previous release no longer takes: a validator that sends a transaction has its
    // account key rotated by the prefix first.
    let rotate_validators: Vec<u32> = if ladder {
        scenario
            .senders()
            .iter()
            .filter_map(|role| validator_position(role))
            .collect()
    } else {
        Vec::new()
    };
    let args = json!({
        "seed": scenario.seed, "rounds": last_round, "profile": "devnet",
        "prefix": {"accounts": scenario.accounts, "ladder": ladder_args, "rotateValidators": rotate_validators},
        "intents": steps,
        "dump": dumps.iter().collect::<Vec<_>>(),
    });
    Ok(Plan {
        args,
        baseline,
        dumps: dumps.into_iter().collect(),
        skipped,
    })
}

/// Run the plan on the oracle and read the answer.
pub fn run(oracle: &mut Oracle, plan: &Plan, timeout: Duration) -> Res<Chain> {
    let answer = oracle.call("n1.replay", plan.args.clone(), timeout)?;
    read(&answer)
}

fn text(v: &Value, what: &str) -> Res<String> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{what} is text in the answer"))
}

fn amount(v: &Value, what: &str) -> Res<u128> {
    text(v, what)?
        .parse()
        .map_err(|_| format!("{what} is not an amount"))
}

/// Read the wrapper's `n1.replay` answer.
pub fn read(answer: &Value) -> Res<Chain> {
    let projection = answer
        .get("projection")
        .ok_or("the answer has no projection")?;
    let mut heights = std::collections::BTreeMap::new();
    for (key, h) in projection["heights"]
        .as_object()
        .ok_or("projection.heights")?
    {
        let height: u32 = key.parse().map_err(|_| format!("height {key}"))?;
        let mut validators = std::collections::BTreeMap::new();
        for (name, v) in h["validators"].as_object().ok_or("validators")? {
            // A validator the scenario registered has its own name; only genesis positions are mapped.
            let Some(position) = name.parse::<u32>().ok() else {
                continue;
            };
            validators.insert(
                position,
                Validator {
                    weight: amount(&v["voteWeight"], "voteWeight")?,
                    rank: v["rank"].as_u64().and_then(|r| u32::try_from(r).ok()),
                    status: Status::from_pq(&v["status"]),
                    produced: v["produced"].as_u64().unwrap_or(0),
                    balance: amount(&v["balance"], "balance")?,
                },
            );
        }
        let mut accounts = std::collections::BTreeMap::new();
        for (role, a) in h["accounts"].as_object().ok_or("accounts")? {
            accounts.insert(
                role.clone(),
                Account {
                    balance: amount(&a["balance"], "account balance")?,
                    nonce: a["nonce"]
                        .as_str()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0),
                },
            );
        }
        let burned = h["supply"]
            .get("burnedTotal")
            .map(|b| amount(b, "burnedTotal"))
            .transpose()?;
        let round = &h["round"];
        let seated: Option<Vec<u32>> = round["active"].as_array().map(|rows| {
            rows.iter()
                .filter_map(|r| r["validator"].as_u64().and_then(|v| u32::try_from(v).ok()))
                .collect()
        });
        heights.insert(
            height,
            Height {
                height,
                validators,
                accounts,
                burned,
                seated,
                round: round["round"].as_u64().and_then(|r| u32::try_from(r).ok()),
                missed: h["missed"]
                    .as_array()
                    .map(|m| {
                        m.iter()
                            .filter_map(|e| e[1].as_u64().and_then(|p| u32::try_from(p).ok()))
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        );
    }
    let mut rounds = Vec::new();
    for r in projection["rounds"].as_array().ok_or("projection.rounds")? {
        let by_position = |field: &str| -> Res<std::collections::BTreeMap<u32, u128>> {
            let mut out = std::collections::BTreeMap::new();
            for (k, v) in r[field]
                .as_object()
                .ok_or_else(|| format!("round {field}"))?
            {
                if let Ok(position) = k.parse::<u32>() {
                    out.insert(position, amount(v, field)?);
                }
            }
            Ok(out)
        };
        let produced: std::collections::BTreeMap<u32, u64> = r["produced"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_u64()?)))
                    .collect()
            })
            .unwrap_or_default();
        let weights: std::collections::BTreeMap<u32, u128> = r["weights"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_str()?.parse().ok()?)))
                    .collect()
            })
            .unwrap_or_default();
        rounds.push(Round {
            round: u32::try_from(r["round"].as_u64().ok_or("round number")?)
                .map_err(|_| "round number")?,
            rewards: by_position("rewards")?,
            donations: by_position("donations")?,
            produced,
            members: r["members"].as_array().map(|m| {
                m.iter()
                    .filter_map(|x| x.as_u64().and_then(|v| u32::try_from(v).ok()))
                    .collect()
            }),
            weights,
            missed_from_every_height: r["missedFromEveryHeight"].as_bool().unwrap_or(false),
            missed: r["missed"]
                .as_object()
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_u64()?)))
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    let accounts = answer["accounts"]
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    Ok(Chain {
        tip: u32::try_from(answer["tip"].as_u64().ok_or("tip")?).map_err(|_| "tip")?,
        transactions: answer["transactions"].as_u64().unwrap_or(0),
        heights,
        rounds,
        addresses: accounts,
        first_free: answer["end"]["firstFree"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok()),
        digest: answer["finalChainDigest"].as_str().map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario() -> Scenario {
        Scenario::parse(
            &json!({
                "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s1", "rounds": 3, "tier": "rounds",
                "accounts": ["a1", "a2"],
                "intents": [
                    {"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]]},
                    {"at": 3, "kind": "burn", "sender": "a2", "amount": "10", "fee": "7000000"},
                    {"at": 20, "kind": "vote", "sender": "a1", "votes": [["v1", 60], ["v2", 40]]},
                    {"at": 30, "kind": "name_register", "sender": "a1", "name": "alice", "fee": "1000000"},
                    {"at": 40, "kind": "update", "sender": "v7", "role": "node"},
                    {"at": 50, "kind": "missed", "validator": "v9", "until": 52},
                ]
            })
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn intents_land_on_the_previous_chain_two_rounds_later_in_blocks_of_their_height() {
        let plan = plan(&scenario()).unwrap();
        assert_eq!(plan.baseline, 108);
        assert_eq!(plan.skipped, [3]);
        let steps = plan.args["intents"].as_array().unwrap();
        assert_eq!(steps[0]["height"], 109);
        assert_eq!(steps[0]["build"].as_array().unwrap().len(), 2);
        assert_eq!(steps[0]["build"][0]["sender"], "a1");
        assert_eq!(
            steps[0]["build"][0]["asset"]["recipients"][0],
            json!(["a2", "100"])
        );
        assert_eq!(steps[0]["build"][1]["fee"], "7000000");
        assert_eq!(
            steps[1]["build"][0]["asset"]["votes"],
            json!([["genesis_1", "60"], ["genesis_2", "40"]])
        );
        assert_eq!(
            steps[2]["build"][0],
            json!({"kind": "validatorUpdate", "sender": "genesis_7",
            "asset": {"role": "node", "scheme": "ml-dsa-65"}, "fee": "50000000"})
        );
        assert_eq!(
            steps[3],
            json!({"step": "missed", "validator": "genesis_9", "fromHeight": 156, "toHeight": 158})
        );
        assert_eq!(plan.args["rounds"], 5);
        assert_eq!(plan.args["prefix"]["ladder"], json!({"activation": 54}));
        for h in [2, 108, 109, 156, 157, 158, 53, 106, 159, 212, 265] {
            assert!(plan.dumps.contains(&h), "{h}");
        }
    }

    #[test]
    fn a_refusal_the_previous_release_must_give_travels_in_the_step() {
        let mut s = scenario();
        s.intents[0].pq = Verdict::Refused("ERR_APPLY".into());
        s.intents[0].because = vec!["balance".into()];
        let spec = spec_of(&s.intents[0]).unwrap();
        assert_eq!(spec["refused"], "ERR_APPLY");
        assert_eq!(spec["because"], json!(["balance"]));
    }

    #[test]
    fn the_ladder_prefix_has_one_compared_round_behind_the_ladder() {
        let mut s = scenario();
        s.tier = Tier::Ladder;
        s.rounds = 1;
        s.intents.truncate(2);
        let p = plan(&s).unwrap();
        assert_eq!(p.baseline, 214);
        assert_eq!(p.args["rounds"], 5);
        assert_eq!(p.args["intents"][0]["height"], 215);
        assert_eq!(p.args["prefix"]["ladder"]["sunset"], 213);
    }

    #[test]
    fn behind_the_block_scheme_a_validator_that_sends_has_its_account_key_rotated() {
        let doc = |tier: &str| {
            Scenario::from_value(&json!({
                "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 1,
                "tier": tier, "accounts": ["a1"],
                "intents": [
                    {"at": 3, "kind": "resign", "sender": "v9"},
                    {"at": 4, "kind": "update", "sender": "v12", "role": "node"},
                    {"at": 5, "kind": "transfer", "sender": "a1", "to": [["a1", "1"]]},
                ],
            }))
            .unwrap()
        };
        let ladder = plan(&doc("ladder")).unwrap();
        assert_eq!(ladder.args["prefix"]["rotateValidators"], json!([9, 12]));
        let rounds = plan(&doc("rounds")).unwrap();
        assert_eq!(rounds.args["prefix"]["rotateValidators"], json!([]));
    }

    #[test]
    fn the_validator_steps_are_named_with_the_words_the_wrapper_translates() {
        let doc = Scenario::from_value(&json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 1,
            "tier": "rounds", "accounts": ["a1"],
            "intents": [
                {"at": 3, "kind": "register", "sender": "a1", "name": "newvalidator"},
                {"at": 4, "kind": "update", "sender": "v12", "role": "consensus"},
                {"at": 5, "kind": "update", "sender": "v12", "role": "node"},
                {"at": 6, "kind": "resign", "sender": "v9"},
                {"at": 7, "kind": "resign", "sender": "v10", "permanent": true},
            ],
        }))
        .unwrap();
        let kinds: Vec<String> = doc
            .intents
            .iter()
            .map(|i| spec_of(i).unwrap()["kind"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            kinds,
            [
                "validatorRegistration",
                "validatorUpdate",
                "validatorUpdate",
                "validatorResignation",
                "validatorResignation"
            ]
        );
        // If the optional previous-release wrapper table is present, verify every word against it.
        if let Ok(words) = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oracle-n1/lib/words.js"
        )) {
            for kind in &kinds {
                assert!(
                    words.contains(&format!("[\"{kind}\", \"")),
                    "{kind} is not in the wrapper's table"
                );
            }
        }
    }

    #[test]
    fn roles_become_the_previous_releases_labels() {
        assert_eq!(label_of("v12"), "genesis_12");
        assert_eq!(label_of("funder"), "genesis-1");
        assert_eq!(label_of("a3"), "a3");
    }
}
