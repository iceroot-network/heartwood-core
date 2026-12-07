//! The assertion tests of the version differential's register: each drives this release's rules
//! (the model over the bridge, or the production builders and decoder) and shows the difference the
//! entry names. The test names are the register's (`Sanctioned::test`).
//!
//! Every transaction is built with the production builders and signed with the production signer;
//! no signature is altered and none is verified here. The refusals shown are ordinary ones (a vote
//! of the wrong shape, a name that is not allowed, a fee below the floor).
//!
//! The retired key role is shown by the decoder on a role byte alone (no key, no proof is read). The
//! entries about attestations and conservation stops need an object that no honest intent makes;
//! they belong to the stages that build those objects and are not driven here (`Sanctioned::test`
//! is `None` for them).

use heartwood_crypto::blocks::{
    BlockHeader, BodySummary, HEADER_V1_LEN, decode_header, encode_header,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{BodyLimits, Operation};
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_difftest::lockstep::id::{
    self, AppliedBlock, Engine, Followed, Forged, InitAnswer, Run, StateEngine, StateProjection,
};
use heartwood_difftest::n1::batch;
use heartwood_difftest::n1::bridge::Bridge;
use heartwood_difftest::n1::ids::{self, Attempt, Identity, Multisig, Signing, Tracker};
use heartwood_difftest::n1::mapping::{
    K, id_validator_name, id_validator_position, pq_validator_label, pq_validator_position,
    to_id_amount, to_pq_amount,
};
use heartwood_difftest::n1::precision::{self, Voter};
use heartwood_difftest::n1::sanctioned::{Observation, Sanctioned};
use heartwood_difftest::n1::scenario::{Scenario, Verdict};
use heartwood_primitives::Amount;
use serde_json::{Value, json};

/// Run a scenario on this release alone (the rules model as the engine).
fn run(doc: Value) -> (Scenario, Run) {
    let scenario = Scenario::from_value(&doc).expect("the scenario is well formed");
    let plan = batch::standalone_plan(&scenario);
    let mut engines: Vec<Box<dyn Engine>> = vec![Box::new(Bridge::start().expect("bridge"))];
    let run = id::run(&mut engines, &plan).expect("the chain is made");
    (scenario, run)
}

fn scenario_doc(name: &str, seed: &str, accounts: &[&str], intents: Value) -> Value {
    json!({
        "format": "heartwood-n1-scenario/1", "name": name, "seed": seed, "rounds": 1,
        "tier": "rounds", "accounts": accounts, "intents": intents,
    })
}

fn verdict(run: &Run, index: usize) -> Verdict {
    run.outcomes
        .iter()
        .find(|o| o.intent == index)
        .map(|o| o.verdict.clone())
        .unwrap_or_else(|| panic!("intent {index} has no outcome"))
}

fn refused(code: &str) -> Verdict {
    Verdict::Refused(code.to_owned())
}

/// The entries of a vote: validators `first` to `last` at `percent` each.
fn entries(first: u32, last: u32, percent: u32) -> Vec<Value> {
    (first..=last)
        .map(|p| json!([format!("v{p}"), percent]))
        .collect()
}

fn weight(run: &Run, height: u32, position: u32) -> u128 {
    run.chain.heights[&height].validators[&position].weight
}

fn balance(run: &Run, height: u32, role: &str) -> u128 {
    run.chain.heights[&height].accounts[role].balance
}

#[test]
fn vote_below_minimum_or_above_cap_refused() {
    // 19 entries, 20 entries with one above 500 basis points, and ten entries of 10 %: refused by
    // the production body reader; 20 entries of 5 % (500 basis points each) are taken.
    let mut one_wide = vec![json!(["v1", 6])];
    one_wide.extend(entries(2, 19, 5));
    one_wide.push(json!(["v20", 4]));
    let mut nineteen = entries(1, 18, 5);
    nineteen.push(json!(["v19", 10]));
    let (_, run) = run(scenario_doc(
        "assert-vote-shape",
        "av1",
        &["a1", "a2", "a3", "a4", "a5"],
        json!([
            {"at": 3, "kind": "vote", "sender": "a1", "votes": [["v1", 50], ["v2", 50]],
             "id": "refused:count_out_of_range"},
            {"at": 4, "kind": "vote", "sender": "a2", "votes": entries(1, 10, 10),
             "id": "refused:count_out_of_range"},
            {"at": 5, "kind": "vote", "sender": "a3", "votes": one_wide,
             "id": "refused:vote_share_range"},
            {"at": 6, "kind": "vote", "sender": "a4", "votes": nineteen,
             "id": "refused:count_out_of_range"},
            {"at": 7, "kind": "vote", "sender": "a5", "votes": entries(1, 20, 5)},
        ]),
    ));
    assert_eq!(verdict(&run, 0), refused("count_out_of_range"));
    assert_eq!(verdict(&run, 1), refused("count_out_of_range"));
    assert_eq!(verdict(&run, 2), refused("vote_share_range"));
    assert_eq!(verdict(&run, 3), refused("count_out_of_range"));
    assert_eq!(verdict(&run, 4), Verdict::Accepted);
    // Only the vote of the right shape counts: 5 % of a5's balance for each of its 20 validators.
    let after = &run.chain.heights[&7];
    let share = balance(&run, 7, "a5") / 20;
    for position in 1..=20 {
        assert!(
            weight(&run, 7, position).abs_diff(share) < 20,
            "position {position}"
        );
    }
    assert_eq!(weight(&run, 7, 21), 0);
    assert_eq!(after.validators.len(), 53);
}

#[test]
fn validator_vote_and_vote_then_register_refused() {
    // A genesis validator's vote is refused; so is the registration of an account that votes. The
    // registration would be accepted otherwise (the second account registers at once).
    let (_, run) = run(scenario_doc(
        "assert-validator-votes",
        "av2",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "vote", "sender": "v3", "votes": entries(1, 20, 5),
             "id": "refused:validator_cannot_vote"},
            {"at": 4, "kind": "vote", "sender": "a1", "votes": entries(1, 20, 5)},
            {"at": 5, "kind": "register", "sender": "a1", "name": "votingperson",
             "id": "refused:has_active_vote"},
            {"at": 6, "kind": "register", "sender": "a2", "name": "freeperson"},
        ]),
    ));
    assert_eq!(verdict(&run, 0), refused("validator_cannot_vote"));
    assert_eq!(verdict(&run, 1), Verdict::Accepted);
    assert_eq!(verdict(&run, 2), refused("has_active_vote"));
    assert_eq!(verdict(&run, 3), Verdict::Accepted);
}

#[test]
fn account_above_cap_carries_no_weight() {
    // a1 holds more than 5 % of the supply (6,000,000 ROOT of 100,000,000) and votes: it carries no
    // weight. a2 votes for other validators and carries its weight. When a1 moves 1,500,000 ROOT
    // to a2 it is below the threshold and counts again.
    let (_, run) = run(scenario_doc(
        "assert-weight-cap",
        "av3",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "transfer", "sender": "funder", "to": [["a1", "600000000000000"]]},
            {"at": 4, "kind": "vote", "sender": "a1", "votes": entries(1, 20, 5)},
            {"at": 5, "kind": "vote", "sender": "a2", "votes": entries(21, 40, 5)},
            {"at": 6, "kind": "transfer", "sender": "a1", "to": [["a2", "150000000000000"]]},
        ]),
    ));
    assert!(
        balance(&run, 4, "a1") > 5_000_000 * 10u128.pow(18),
        "a1 is above 5 %"
    );
    for position in 1..=20 {
        assert_eq!(
            weight(&run, 4, position),
            0,
            "capped voter, position {position}"
        );
    }
    let a2_share = balance(&run, 5, "a2") / 20;
    for position in 21..=40 {
        assert!(weight(&run, 5, position).abs_diff(a2_share) < 20);
    }
    let a1 = balance(&run, 6, "a1");
    assert!(a1 < 5_000_000 * 10u128.pow(18), "a1 is below 5 % now");
    for position in 1..=20 {
        assert!(
            weight(&run, 6, position).abs_diff(a1 / 20) < 20,
            "counts again, position {position}"
        );
    }
}

#[test]
fn vote_up_to_limit_accepted_beyond_refused() {
    // The longest vote an honest sender makes: 53 entries of 20-letter names, 1 + 53 x 23 = 1,220
    // bytes, above the previous release's 1,024 and within the 1,280 of this one. A 54th entry is
    // refused by the entry count.
    let mut ids = Identity::new("av4").unwrap();
    let signing = Signing::new([9; 32]);
    let sender = ids.address("a1");
    let builder = Builder::new(sender, 2, Amount::new(1), &signing.scope, &signing.rules);
    let names: Vec<String> = (0..54)
        .map(|n| {
            let (hi, lo) = (b'a' + (n / 26) as u8, b'a' + (n % 26) as u8);
            format!("validatornamenum{}{}xx", hi as char, lo as char)
        })
        .collect();
    assert!(names.iter().all(|n| n.len() == 20));
    let basis_points = |count: usize| -> Vec<u16> {
        let base = 10_000 / count as u16;
        let extra = 10_000 % count as u16;
        (0..count)
            .map(|i| base + u16::from((i as u16) < extra))
            .collect()
    };
    let make = |count: usize| {
        let bps = basis_points(count);
        let pairs: Vec<(&str, u16)> = names
            .iter()
            .take(count)
            .map(String::as_str)
            .zip(bps)
            .collect();
        builder.vote(&pairs)
    };
    let length = 1 + 53 * (1 + 20 + 2);
    assert!(length > 1_024 && length <= 1_280);
    let unsigned = make(53).expect("53 entries of 20-letter names are taken");
    let unsigned_bytes =
        heartwood_crypto::transactions::encode_unsigned(&unsigned).expect("encodes");
    assert!(
        unsigned_bytes.len() >= length,
        "the unsigned part is {} bytes",
        unsigned_bytes.len()
    );
    match make(54) {
        Err(error) => assert_eq!(error.code(), Some("count_out_of_range")),
        Ok(_) => panic!("54 entries must be refused"),
    }
}

#[test]
fn registration_surcharge_applied() {
    // A registration at the previous release's fee (80 ROOT) is below this release's floor (about
    // 250 ROOT, the surcharge included); at 251 ROOT it is taken, and the surcharge is burned.
    let (_, run) = run(scenario_doc(
        "assert-surcharge",
        "av5",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "register", "sender": "a1", "name": "cheapperson",
             "fee": "8000000000", "id": "refused:fee_too_low"},
            {"at": 4, "kind": "register", "sender": "a2", "name": "payingperson",
             "fee": "25100000000"},
        ]),
    ));
    assert_eq!(verdict(&run, 0), refused("fee_too_low"));
    assert_eq!(verdict(&run, 1), Verdict::Accepted);
    let before = run.chain.heights[&3].burned.unwrap();
    let after = run.chain.heights[&4].burned.unwrap();
    assert_eq!(after - before, 25_100_000_000 * K * 9 / 10);
}

#[test]
fn reserved_banned_and_nonletter_names_refused() {
    let (_, run) = run(scenario_doc(
        "assert-names",
        "av6",
        &["a1", "a2", "a3", "a4", "a5", "a6"],
        json!([
            {"at": 3, "kind": "register", "sender": "a1", "name": "badname1", "id": "refused:bad_name"},
            {"at": 4, "kind": "register", "sender": "a2", "name": "admin", "id": "refused:name_reserved"},
            {"at": 5, "kind": "register", "sender": "a3", "name": "myiceroot",
             "id": "refused:name_forbidden_substring"},
            {"at": 6, "kind": "register", "sender": "a4", "name": "myheartwoodpool",
             "id": "refused:name_forbidden_substring"},
            {"at": 7, "kind": "register", "sender": "a5", "name": "xscammerx", "id": "refused:name_banned"},
            {"at": 8, "kind": "register", "sender": "a6", "name": "goodname"},
        ]),
    ));
    assert_eq!(verdict(&run, 0), refused("bad_name"));
    assert_eq!(verdict(&run, 1), refused("name_reserved"));
    assert_eq!(verdict(&run, 2), refused("name_forbidden_substring"));
    assert_eq!(verdict(&run, 3), refused("name_forbidden_substring"));
    assert_eq!(verdict(&run, 4), refused("name_banned"));
    assert_eq!(verdict(&run, 5), Verdict::Accepted);
}

#[test]
fn name_register_claim_and_share_declare_accepted() {
    // NAME_REGISTER by an account and SHARE_DECLARE by a validator are taken; the previous release
    // has neither. (NAME_CLAIM is not a scenario intent and is not driven here.) A SHARE_DECLARE
    // from an account that is no validator is an ordinary refusal.
    let (_, run) = run(scenario_doc(
        "assert-names-and-terms",
        "av7",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "name_register", "sender": "a1", "name": "alice", "pq": "absent"},
            {"at": 4, "kind": "share_declare", "sender": "a2", "share_bp": 500, "days": 7,
             "payout": "a1", "pq": "absent", "id": "refused:not_validator"},
            {"at": 5, "kind": "register", "sender": "a2", "name": "termsperson"},
            {"at": 6, "kind": "share_declare", "sender": "a2", "share_bp": 500, "days": 7,
             "payout": "a1", "pq": "absent"},
        ]),
    ));
    assert_eq!(verdict(&run, 0), Verdict::Accepted);
    assert_eq!(verdict(&run, 1), refused("not_validator"));
    assert_eq!(verdict(&run, 2), Verdict::Accepted);
    assert_eq!(verdict(&run, 3), Verdict::Accepted);
}

#[test]
fn fee_floor_uses_base_rate_and_witness_allowance() {
    // The floor of a one-recipient transfer is 316 units of the base rate when the key is on record
    // and 1,292 for the account's first transaction, which carries its key (fees.md, section 5);
    // the base rate is 3.125 x 10^13 base units, so a fee in the previous release's unit (10^10
    // base units) is 987,500 and 4,037,500. A fee of ten units less is refused.
    let (_, run) = run(scenario_doc(
        "assert-fee-floor",
        "av8",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "1000000"]],
             "fee": "4037490", "id": "refused:fee_too_low"},
            {"at": 4, "kind": "transfer", "sender": "a1", "to": [["a2", "1000000"]],
             "fee": "4037500"},
            {"at": 5, "kind": "transfer", "sender": "a1", "to": [["a2", "1000000"]],
             "fee": "987490", "id": "refused:fee_too_low"},
            {"at": 6, "kind": "transfer", "sender": "a1", "to": [["a2", "1000000"]],
             "fee": "987500"},
        ]),
    ));
    assert_eq!(verdict(&run, 0), refused("fee_too_low"));
    assert_eq!(verdict(&run, 1), Verdict::Accepted);
    assert_eq!(verdict(&run, 2), refused("fee_too_low"));
    assert_eq!(verdict(&run, 3), Verdict::Accepted);
}

#[test]
fn key_carried_in_first_transaction_members_increasing() {
    // The account's first transaction (nonce 1) carries its key (1,952 bytes more); the next does
    // not. A multisig account's witness lists its members in strictly increasing order.
    let mut ids = Identity::new("av9").unwrap();
    let signing = Signing::new([5; 32]);
    let scenario = Scenario::from_value(&scenario_doc(
        "assert-carriage",
        "av9",
        &["a1", "a2"],
        json!([
            {"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "1000"]]},
        ]),
    ))
    .unwrap();
    let intent = &scenario.intents[0];
    let tracker = Tracker::default();
    let built = |ids: &mut Identity, tracker: &Tracker, ahead: u64| match ids::build(
        ids, tracker, &signing, intent, ahead, 0,
    )
    .unwrap()
    {
        Attempt::Built(b) => b.bytes,
        Attempt::Refused { code, .. } => panic!("refused: {code}"),
    };
    let decode =
        |bytes: &[u8]| Transaction::<Operation>::decode(bytes, &TxRules::default()).unwrap();
    let first = built(&mut ids, &tracker, 0);
    let second = built(&mut ids, &tracker, 1);
    let (first_tx, second_tx) = (decode(&first), decode(&second));
    assert!(first_tx.carried_key().is_some(), "nonce 1 carries the key");
    assert!(second_tx.carried_key().is_none(), "nonce 2 does not");
    assert_eq!(first.len() - second.len(), 1_952);

    let mut tracker = Tracker::default();
    tracker.accounts.insert(
        "a1".into(),
        ids::AccountTrack {
            nonce: 4,
            key_gen: 0,
            multisig: Some(Multisig {
                threshold: 3,
                members: 5,
                generation: 1,
            }),
        },
    );
    let multi = decode(&built(&mut ids, &tracker, 0));
    let members: Vec<u8> = multi.witnesses().iter().map(|w| w.member).collect();
    assert_eq!(members, [0, 1, 2]);
    assert!(members.windows(2).all(|w| w[0] < w[1]));
    assert!(multi.carried_key().is_none());
}

#[test]
fn rounding_residual_explained_by_projection() {
    // 100,000,001 units split over 20 entries of 500 basis points: the previous release (8
    // decimals) gives 5,000,000 each and the one leftover unit to the first entry; this release
    // (a balance 10^10 times larger) splits exactly. The residual is exact, smaller than one unit
    // of the previous release for each voter, and the positions add to zero.
    let entries: Vec<(u32, u16)> = (1..=20).map(|p| (p, 500)).collect();
    for balance in [100_000_001u128, 100_000_002] {
        let old = precision::weights(
            &[Voter {
                balance,
                entries: entries.clone(),
            }],
            None,
        )
        .unwrap();
        let new = precision::weights(
            &[Voter {
                balance: balance * K,
                entries: entries.clone(),
            }],
            None,
        )
        .unwrap();
        let residual = precision::residual(&old, &new);
        assert!(precision::within_bound(&residual, &old.voters));
        assert_eq!(residual.values().sum::<i128>(), 0);
        let leftover = (balance % 20) as usize;
        for (position, r) in &residual {
            // The first `leftover` positions took one more unit before; they are lower now by the
            // fraction of a unit that this release keeps.
            let expected = if (*position as usize) <= leftover {
                (balance % 20) as i128 * K as i128 / 20 - K as i128
            } else {
                (balance % 20) as i128 * K as i128 / 20
            };
            assert_eq!(*r, expected, "position {position}, balance {balance}");
        }
    }
}

#[test]
fn every_scenario_file_gives_its_verdicts_on_this_release() {
    // The ID side of each scenario file of the repository: every intent ends as the file says.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/id");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty());
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        let (scenario, run) = run(doc);
        for intent in scenario.intents.iter().filter(|i| i.is_transaction()) {
            if intent.id == Verdict::Absent {
                continue;
            }
            assert_eq!(
                verdict(&run, intent.index),
                intent.id,
                "{}: intent {}",
                path.display(),
                intent.index
            );
        }
    }
}

#[test]
fn projection_maps_addresses_amounts_and_ids() {
    // Validators by genesis position, amounts by 10^10, and an account's address by the address of
    // its first key (a rotation does not move it).
    for position in 1..=53 {
        assert_eq!(
            id_validator_position(&id_validator_name(position)),
            Some(position)
        );
        assert_eq!(
            pq_validator_position(&pq_validator_label(position)),
            Some(position)
        );
    }
    assert_eq!(id_validator_name(1), "validatoraa");
    assert_eq!(id_validator_name(53), "validatorca");
    assert_eq!(pq_validator_label(1), "genesis_1");
    assert_eq!(to_id_amount(7), Some(7 * K));
    assert_eq!(to_pq_amount(7 * K), Some(7));
    assert_eq!(to_pq_amount(7 * K + 1), None, "a residual is not a mapping");
    assert!(
        Sanctioned::AddressAndAmountMapping.explains(&Observation::Amount { pq: 7, id: 7 * K })
    );
    let mut ids = Identity::new("av10").unwrap();
    assert_eq!(ids.address("a1"), ids.address_of_label("a1/account/0"));
    assert_ne!(ids.address("a1"), ids.address_of_label("a1/account/1"));
}

#[test]
fn header_without_total_amount_with_finality_fields() {
    // The header is 249 bytes: no total amount, the producer a 32-byte address, the finality
    // fields and the set hash present and zero until finality is switched on.
    let header = BlockHeader::genesis(
        [3; 32],
        &BodySummary {
            count: 54,
            payload_length: 1000,
            payload_root: [1; 32],
            witness_root: [2; 32],
        },
    );
    let bytes = encode_header(&header).unwrap();
    assert_eq!(bytes.len(), HEADER_V1_LEN);
    assert_eq!(header.producer.len(), 32);
    assert!(header.finality_fields_are_zero());
    assert_eq!(
        decode_header(&bytes, |version, _| version == 1, false).unwrap(),
        header
    );
    assert!(Sanctioned::HeaderFields.explains(&Observation::Header {
        length: bytes.len(),
        producer: header.producer.len(),
    }));
}

#[test]
fn genesis_types_and_context_checked() {
    // The genesis block holds the typed issuance and the validator registrations only, no vote,
    // all signed under the ceremony id.
    let mut ids = Identity::new("av11").unwrap();
    let genesis = ids::genesis(&mut ids).unwrap();
    let rules = TxRules::default().for_genesis();
    let types: Vec<(u32, u32)> = genesis
        .transactions
        .iter()
        .map(|bytes| {
            let tx =
                Transaction::<Operation>::decode(bytes, &rules).expect("a genesis transaction");
            let (group, ty) = tx.unsigned().operation.type_pair();
            (group, u32::from(ty))
        })
        .collect();
    assert_eq!(types.len(), 54);
    assert!(Sanctioned::GenesisShape.explains(&Observation::Genesis {
        types: &types,
        has_vote: false,
        ceremony_context: true,
    }));
    assert!(!Sanctioned::GenesisShape.explains(&Observation::Genesis {
        types: &types,
        has_vote: true,
        ceremony_context: true,
    }));
}

#[test]
fn retired_role_refused_no_new_role() {
    // VALIDATOR_UPDATE takes the roles 2 and 3. The decoder judges the role byte before anything
    // else: 4 is the retired role, 5 and above never existed, 0 and 1 are other slots' roles.
    let limits = BodyLimits::fresh();
    let read = |bytes: &[u8]| {
        Operation::read(
            OperationKind::ValidatorUpdate,
            &mut Reader::new(bytes),
            0,
            &limits,
        )
        .err()
        .map(|error| error.code())
    };
    assert_eq!(read(&[4]), Some("retired_role"));
    for role in [5u8, 6, 17, 255] {
        assert_eq!(read(&[role]), Some("unknown_role"), "role {role}");
    }
    for role in [0u8, 1] {
        assert_eq!(read(&[role]), Some("role_mismatch"), "role {role}");
    }
    // The two roles it takes pass the role byte and stop on the missing key (a cut body).
    for role in [2u8, 3] {
        let code = read(&[role]);
        assert!(
            code.is_some_and(|c| !matches!(c, "retired_role" | "unknown_role" | "role_mismatch")),
            "role {role}: {code:?}"
        );
    }
}

/// A scenario that uses every operation a scenario can express, multisig included.
fn mixed_doc() -> Value {
    json!({
        "format": "heartwood-n1-scenario/1", "name": "assert-mixed", "seed": "av12", "rounds": 1,
        "tier": "ladder", "accounts": ["a1", "a2", "a3", "a4"],
        "intents": [
            {"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100000000"], ["a3", "5000"]]},
            {"at": 4, "kind": "vote", "sender": "a1", "votes": entries(1, 20, 5)},
            {"at": 5, "kind": "burn", "sender": "a2", "amount": "100000000"},
            {"at": 6, "kind": "rotate", "sender": "a3"},
            {"at": 7, "kind": "update", "sender": "v7", "role": "node"},
            {"at": 8, "kind": "update", "sender": "v8", "role": "consensus"},
            {"at": 9, "kind": "register", "sender": "a4", "name": "extravalidator"},
            {"at": 10, "kind": "name_register", "sender": "a2", "name": "alice", "pq": "absent"},
            {"at": 11, "kind": "multisig", "sender": "a3", "threshold": 2, "members": 3},
            {"at": 12, "kind": "transfer", "sender": "a3", "to": [["a1", "1000"]]},
            {"at": 13, "kind": "share_declare", "sender": "a4", "share_bp": 500, "days": 7,
             "payout": "a1", "pq": "absent"},
            {"at": 14, "kind": "vote", "sender": "a2", "votes": entries(1, 2, 50),
             "id": "refused:count_out_of_range"},
            {"at": 15, "kind": "vote", "sender": "a2", "votes": entries(30, 49, 5)},
        ],
    })
}

#[test]
fn the_state_machine_follows_the_model_to_the_same_digests() {
    // The rules model leads: it judges, forges and applies each block. The Rust state machine takes
    // the same block (the header and the transactions the model kept), applies it with the
    // production handlers, which verify every signature, and runs its consistency check; its
    // running digest must be the model's after every block. The run stops at the first block where
    // they differ.
    let scenario = Scenario::from_value(&mixed_doc()).unwrap();
    let plan = batch::standalone_plan(&scenario);
    let mut engines: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start().unwrap()),
        Box::new(StateEngine::default()),
    ];
    let run = id::run(&mut engines, &plan).expect("the state machine agrees at every block");
    assert_eq!(run.engines, ["model", "state"]);
    assert_eq!(run.blocks.len(), 52);
    for (index, intent) in scenario.intents.iter().enumerate() {
        assert_eq!(verdict(&run, index), intent.id, "intent {index}");
    }
}

/// An engine that follows like the state machine but reports a digest that is not the model's.
struct Liar(StateEngine);

impl Engine for Liar {
    fn name(&self) -> &'static str {
        "liar"
    }
    fn init(&mut self, genesis: &ids::GenesisBuild, validators: u32) -> Result<InitAnswer, String> {
        self.0.init(genesis, validators)
    }
    fn forge(&mut self, txs: &[Vec<u8>], down: &[[u8; 32]]) -> Result<Forged, String> {
        self.0.forge(txs, down)
    }
    fn apply(&mut self, signature: &[u8]) -> Result<AppliedBlock, String> {
        self.0.apply(signature)
    }
    fn project(&mut self, accounts: &[[u8; 32]]) -> Result<StateProjection, String> {
        self.0.project(accounts)
    }
    fn revert(&mut self, blocks: u32) -> Result<String, String> {
        self.0.revert(blocks)
    }
    fn follows(&self) -> bool {
        true
    }
    fn follow(&mut self, block: &Followed) -> Result<String, String> {
        let mut altered = block.clone();
        // Not a signature: the digest the leader reports, as a following engine is told it.
        altered.digest = "00".repeat(32);
        self.0.follow(&altered)
    }
}

#[test]
fn a_following_engine_that_disagrees_stops_the_run_at_the_first_block() {
    let scenario = Scenario::from_value(&scenario_doc(
        "assert-disagree",
        "av13",
        &["a1", "a2"],
        json!([{"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "1000"]]}]),
    ))
    .unwrap();
    let plan = batch::standalone_plan(&scenario);
    let mut engines: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start().unwrap()),
        Box::new(Liar(StateEngine::default())),
    ];
    let error = id::run(&mut engines, &plan).expect_err("the digests differ");
    assert!(error.contains("at height 2"), "{error}");
    assert!(error.contains("differs from the model's"), "{error}");
}
