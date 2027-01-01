//! The distribution profile: a 53-validator rehearsal genesis built from signed inputs, twice to
//! equal bytes, rebuilt by the Python reference, and the policy refusals of the profile.
//!
//! DRAFT: not approved for a public network. Every address, key and name here is a synthetic value
//! derived from a label by SHA-256 (`seed`); none is a real one. Every request is made by the
//! production builders with valid signatures, for the ceremony it is used in or, in one case, for
//! another ceremony by a valid key. A case that needs an altered byte, a changed signature or a
//! changed block is not here; a separate list of cases to run by hand holds it.

#[path = "common/distribution_v1.rs"]
mod distribution_v1;
#[path = "common/distribution_world.rs"]
mod distribution_world;

use distribution_world::*;

use std::collections::HashMap;
use std::process::Command;

use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::genesis::devnet;
use heartwood_crypto::genesis::distribution::{
    DONATION_ACCOUNTS, DistributionPlan, Pool, PoolLine, build_distribution, check_policy,
    verify_distribution,
};
use heartwood_crypto::genesis::{
    GenesisError, GenesisInputs, GenesisOutput, KeyExclusionList, SignedRegistration,
    SignedTransaction,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::TxRules;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::AnySecretKey;
use heartwood_primitives::{Address, Amount, Hrp, KeyRole, hex};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn code(result: Result<GenesisOutput, GenesisError>) -> String {
    match result {
        Err(error) => error.code().to_owned(),
        Ok(_) => "accepted".to_owned(),
    }
}

fn build_code(inputs: &GenesisInputs, plan: &DistributionPlan) -> String {
    code(build_distribution(inputs, plan, &fixture()))
}

fn decoded(output: &GenesisOutput) -> Vec<Tx> {
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).expect("decodes");
    let rules = TxRules::default().for_genesis();
    block
        .transactions
        .iter()
        .map(|bytes| Tx::decode(bytes, &rules).expect("a transaction"))
        .collect()
}

// ---- the rehearsal genesis --------------------------------------------------------------------

#[test]
fn the_distribution_genesis_builds_twice_to_equal_bytes_and_verifies() {
    let world = world();
    let again = build_distribution(&world.inputs, &world.plan, &fixture()).expect("a second build");
    assert_eq!(again.block.bytes, world.output.block.bytes);
    assert_eq!(again.genesis_hash, world.output.genesis_hash);
    assert!(again.manifest.same_as(&world.output.manifest));
    verify_distribution(&world.output, &world.inputs, &world.plan, &fixture())
        .expect("the build verifies");
    assert_eq!(world.output.block.header.height, 1);
    assert_eq!(
        world.output.block.header.previous_block,
        world.output.ceremony_id
    );
}

#[test]
fn the_body_holds_the_four_groups_and_only_section_4_7_types() {
    let kinds: Vec<&str> = decoded(&world().output).iter().map(Tx::type_name).collect();
    let count = |name: &str| kinds.iter().filter(|kind| **kind == name).count();
    assert_eq!(count("GENESIS_ISSUE"), 1);
    assert_eq!(
        count("MULTISIG_REGISTER"),
        POOL_ACCOUNTS.len() + DONATION_ACCOUNTS
    );
    assert_eq!(count("NAME_REGISTER"), 2);
    assert_eq!(count("VALIDATOR_REGISTER"), 53);
    assert_eq!(kinds.len(), 1 + 8 + 2 + 53, "no other transaction, no vote");
    // genesis.md, Profiles: the fixed part of a distribution genesis, 8 conversions and 53
    // registrations of 11-letter names, is 931,126 bytes.
    let fixed: usize = decoded(&world().output)
        .iter()
        .filter(|tx| matches!(tx.type_name(), "MULTISIG_REGISTER" | "VALIDATOR_REGISTER"))
        .map(Tx::len)
        .sum();
    assert_eq!(fixed, 931_126);
    let order: Vec<&str> = {
        let mut order = kinds.clone();
        order.dedup();
        order
    };
    assert_eq!(
        order,
        [
            "GENESIS_ISSUE",
            "MULTISIG_REGISTER",
            "NAME_REGISTER",
            "VALIDATOR_REGISTER"
        ]
    );
}

#[test]
fn the_six_pools_hold_their_amounts_and_the_supply_is_ten_to_the_26() {
    let world = world();
    let mut issued: HashMap<[u8; 32], u128> = HashMap::new();
    for tx in decoded(&world.output) {
        if let Operation::GenesisIssue(record) = &tx.unsigned().operation {
            for entry in &record.lines {
                issued.insert(entry.recipient, entry.amount);
            }
        }
    }
    assert_eq!(issued.values().sum::<u128>(), 10u128.pow(26));
    let held = |pool: Pool| issued[&world.plan.account(pool).expect("an account")];
    assert_eq!(held(Pool::Security), (30_000_000 - 25_000) * ONE_ROOT);
    assert_eq!(held(Pool::Developer), (20_000_000 - 10_000) * ONE_ROOT);
    // What is not credited to participants stays in the pool's own account. The reserve does not take it.
    assert_eq!(
        held(Pool::Participation),
        (20_000_000 - 3_500_000) * ONE_ROOT
    );
    assert_eq!(held(Pool::Campaigns), 10_000_000 * ONE_ROOT);
    assert_eq!(held(Pool::Reserve), 10_000_000 * ONE_ROOT);
    assert_eq!(held(Pool::Community), 10_000_000 * ONE_ROOT);
    assert_eq!(world.plan.account(Pool::Team), None);
    for line in &world.plan.lines {
        assert_eq!(issued[&line.recipient], line.amount);
    }
    // The donation accounts are converted but hold no allocation.
    for label in donation_labels() {
        assert!(!issued.contains_key(&donation_account(&label)));
    }
    assert_eq!(
        issued.len(),
        6 + 5,
        "six pool accounts and five bound lines"
    );
}

#[test]
fn every_conversion_is_two_of_three_and_the_eight_accounts_are_distinct() {
    let world = world();
    let mut accounts = std::collections::HashSet::new();
    for tx in decoded(&world.output) {
        if let Operation::MultisigRegister(registration) = &tx.unsigned().operation {
            assert_eq!((registration.threshold, registration.members.len()), (2, 3));
            assert!(accounts.insert(tx.unsigned().sender));
        }
    }
    assert_eq!(accounts.len(), 8);
}

#[test]
fn a_request_signed_under_another_ceremony_by_a_valid_key_is_refused() {
    let world = world();
    let elsewhere = Desk::new(OTHER_NONCE);
    let mut inputs = world.inputs.clone();
    inputs.validator_requests[7] = elsewhere.validator(7);
    assert_eq!(build_code(&inputs, &world.plan), "bad_signature");
    let mut inputs = world.inputs.clone();
    inputs.pool_conversions[1] = elsewhere.two_of_three("pool/developer");
    assert_eq!(build_code(&inputs, &world.plan), "bad_signature");
}

// ---- the policy -------------------------------------------------------------------------------

#[test]
fn a_missing_donation_conversion_fails_the_build_and_the_policy() {
    let world = world();
    let mut inputs = world.inputs.clone();
    inputs.pool_conversions.pop();
    assert_eq!(build_code(&inputs, &world.plan), "conversion_missing");
    assert_eq!(
        check_policy(&inputs, &world.plan, &fixture())
            .unwrap_err()
            .code(),
        "conversion_missing"
    );
    let mut none = world.inputs.clone();
    none.pool_conversions.clear();
    assert_eq!(build_code(&none, &world.plan), "conversion_missing");
}

#[test]
fn a_conversion_that_is_not_two_of_three_is_refused() {
    let world = world();
    let desk = Desk::new(NONCE);
    let donation = donation_labels()[1].clone();
    let members = |count: usize| -> Vec<String> {
        (0..count)
            .map(|i| format!("{donation}/member/{i}"))
            .collect()
    };
    let swap = |replacement: SignedTransaction| {
        let mut inputs = world.inputs.clone();
        let at = inputs
            .pool_conversions
            .iter()
            .position(|c| {
                Tx::decode(&c.0, &TxRules::default().for_genesis())
                    .map(|tx| tx.unsigned().sender == address(&format!("{donation}/account")))
                    .unwrap_or(false)
            })
            .expect("the donation conversion");
        inputs.pool_conversions[at] = replacement;
        inputs
    };
    for (threshold, count) in [(1, 3), (3, 3), (2, 2), (2, 4), (1, 2)] {
        let inputs = swap(desk.conversion(&donation, threshold, &members(count)));
        assert_eq!(
            build_code(&inputs, &world.plan),
            "conversion_threshold",
            "{threshold} of {count}"
        );
    }
}

#[test]
fn a_conversion_of_another_account_or_a_second_conversion_is_refused() {
    let world = world();
    let desk = Desk::new(NONCE);
    let mut extra = world.inputs.clone();
    extra.pool_conversions.push(desk.two_of_three("stranger"));
    assert_eq!(build_code(&extra, &world.plan), "conversion_extra");
}

#[test]
fn a_donation_account_equal_to_a_pool_account_or_allocated_is_refused() {
    let world = world();
    let mut same = world.plan.clone();
    same.accounts[1].1 = address("donation/0/account");
    assert_eq!(build_code(&world.inputs, &same), "donation_not_distinct");
    let mut paid = world.plan.clone();
    paid.lines.push(PoolLine {
        pool: Pool::Security,
        recipient: address("donation/1/account"),
        amount: ONE_ROOT,
    });
    assert_eq!(build_code(&world.inputs, &paid), "donation_allocated");
}

#[test]
fn the_pool_accounts_must_be_six_and_the_lines_within_their_pools() {
    let world = world();
    let mut short = world.plan.clone();
    short.accounts.pop();
    assert_eq!(build_code(&world.inputs, &short), "pool_account_missing");
    let mut over = world.plan.clone();
    over.lines
        .push(line(Pool::Participation, "participant/9", 17_000_000));
    assert_eq!(build_code(&world.inputs, &over), "pool_overdrawn");
}

#[test]
fn a_key_on_the_exclusion_list_is_refused() {
    let world = world();
    let listed = |keys: Vec<[u8; 32]>, addresses: Vec<[u8; 32]>| {
        let mut inputs = world.inputs.clone();
        inputs.excluded_keys = Some(KeyExclusionList {
            key_ids: keys,
            addresses,
        });
        inputs
    };
    let key_id = |label: &str| public_key_of(&secret(label)).key_id().0;
    for (what, inputs) in [
        (
            "a consensus key",
            listed(vec![key_id("validator/3/consensus")], vec![]),
        ),
        (
            "a node key",
            listed(vec![key_id("validator/4/node")], vec![]),
        ),
        (
            "a pool member key",
            listed(vec![key_id("pool/developer/member/1")], vec![]),
        ),
        (
            "a donation member key",
            listed(vec![key_id("donation/0/member/2")], vec![]),
        ),
        (
            "an allocation address",
            listed(vec![], vec![raw_address("participant/1")]),
        ),
        (
            "a pool account address",
            listed(vec![], vec![address("pool/developer/account")]),
        ),
    ] {
        assert_eq!(build_code(&inputs, &world.plan), "excluded_key", "{what}");
    }
    // A list of other keys changes nothing.
    let other = listed(
        vec![key_id("not-in-the-genesis")],
        vec![raw_address("nobody")],
    );
    assert_eq!(build_code(&other, &world.plan), "accepted");
}

#[test]
fn a_validator_key_equal_to_an_account_key_is_refused() {
    let world = world();
    let desk = Desk::new(NONCE);
    // The consensus key is the validator's own account key.
    let mut own = world.inputs.clone();
    own.validator_requests[0] = desk.registration(
        "validator/0/account",
        &validator_name(0),
        "validator/0/account",
        "validator/0/node",
    );
    assert_eq!(build_code(&own, &world.plan), "key_equals_account_key");
    // The node key is another validator's account key.
    let mut other = world.inputs.clone();
    other.validator_requests[1] = desk.registration(
        "validator/1/account",
        &validator_name(1),
        "validator/1/consensus",
        "validator/2/account",
    );
    assert_eq!(build_code(&other, &world.plan), "key_equals_account_key");
    // The consensus key is a pool member key.
    let mut member = world.inputs.clone();
    member.validator_requests[2] = desk.registration(
        "validator/2/account",
        &validator_name(2),
        "pool/developer/member/0",
        "validator/2/node",
    );
    assert_eq!(build_code(&member, &world.plan), "key_in_use");
    // A participation line to the address of a validator's node key.
    let mut paid = world.plan.clone();
    paid.lines.push(PoolLine {
        pool: Pool::Participation,
        recipient: address("validator/5/node"),
        amount: ONE_ROOT,
    });
    assert_eq!(build_code(&world.inputs, &paid), "key_equals_account_key");
}

#[test]
fn a_duplicated_consensus_key_is_refused_and_a_shared_node_key_is_not() {
    let world = world();
    let desk = Desk::new(NONCE);
    let mut twice = world.inputs.clone();
    twice.validator_requests[10] = desk.registration(
        "validator/10/account",
        &validator_name(10),
        "validator/11/consensus",
        "validator/10/node",
    );
    assert_eq!(build_code(&twice, &world.plan), "key_in_use");
    // Node-role sharing across validators, each with its own proof, is permitted.
    let mut shared = world.inputs.clone();
    shared.validator_requests[12] = desk.registration(
        "validator/12/account",
        &validator_name(12),
        "validator/12/consensus",
        "validator/13/node",
    );
    assert_eq!(build_code(&shared, &world.plan), "accepted");
}

#[test]
fn a_key_of_the_public_development_seed_fixture_is_refused() {
    let world = world();
    let desk = Desk::new(NONCE);
    let seeds = fixture();
    let fixture_secret =
        |bytes: &[u8; 32]| AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(*bytes)));
    // A team name sent from a fixture account.
    let fixture_account = fixture_secret(&seeds.accounts[0].seed);
    let mut name = world.inputs.clone();
    name.names[0] = desk.signed(&fixture_account, 1, |b| {
        b.name_register("iceroottesta").expect("a name")
    });
    assert_eq!(build_code(&name, &world.plan), "devnet_fixture_key");
    // A registration whose consensus key is a fixture validator's.
    let mut validator = world.inputs.clone();
    let consensus = fixture_secret(&seeds.validators[0].consensus);
    validator.validator_requests[4] =
        SignedRegistration(desk.signed(&secret("validator/4/account"), 1, |b| {
            let c = b.prove(KeyRole::Consensus, &consensus).expect("proof");
            let n = b
                .prove(KeyRole::Node, &secret("validator/4/node"))
                .expect("proof");
            b.validator_register(Some(&validator_name(4)), c, n)
                .expect("a registration")
        }));
    assert_eq!(build_code(&validator, &world.plan), "devnet_fixture_key");
    // An allocation to a fixture account's address.
    let mut paid = world.plan.clone();
    paid.lines.push(PoolLine {
        pool: Pool::Participation,
        recipient: *devnet::address_of_seed(&seeds.accounts[1].seed).as_bytes(),
        amount: ONE_ROOT,
    });
    assert_eq!(build_code(&world.inputs, &paid), "devnet_fixture_key");
    // An allocation to the address of a fixture validator's consensus key or node key: the key
    // derives from the public phrase, so anyone could spend the line.
    for (what, seed) in [
        ("a consensus key", &seeds.validators[0].consensus),
        ("a node key", &seeds.validators[1].node),
    ] {
        let mut paid = world.plan.clone();
        paid.lines.push(PoolLine {
            pool: Pool::Participation,
            recipient: *devnet::address_of_seed(seed).as_bytes(),
            amount: ONE_ROOT,
        });
        assert_eq!(
            build_code(&world.inputs, &paid),
            "devnet_fixture_key",
            "{what}"
        );
    }
}

#[test]
fn two_pool_accounts_may_share_their_three_member_keys() {
    // One set of signers holds several pool accounts: each account is converted on its own, to the
    // same three member keys, and the genesis builds. The reference builds the same block.
    let world = world();
    let desk = Desk::new(NONCE);
    let shared: Vec<String> = (0..3)
        .map(|i| format!("shared-signers/member/{i}"))
        .collect();
    let mut inputs = world.inputs.clone();
    for (slot, pool) in [(1, "developer"), (2, "participation")] {
        inputs.pool_conversions[slot] = desk.conversion(&format!("pool/{pool}"), 2, &shared);
    }
    let output = build_distribution(&inputs, &world.plan, &fixture()).expect("it builds");
    verify_distribution(&output, &inputs, &world.plan, &fixture()).expect("it verifies");
    let answer = idref(&bundle(&inputs, &world.plan), "shared-members");
    assert_eq!(answer["refusal"], Value::Null, "{answer}");
    assert_eq!(
        answer["block"].as_str().expect("block"),
        hex::encode(&output.block.bytes)
    );
    assert_eq!(
        answer["genesisHash"].as_str().expect("hash"),
        hex::encode(&output.genesis_hash)
    );
}

#[test]
fn a_conversion_may_name_the_key_of_an_account_converted_before_it() {
    // The conversion removes the account's key from the key index (`operations.md`, section 6), so
    // the conversion of the account that sorts next names it as a member and the genesis builds. The
    // reference builds the same block.
    let world = world();
    let desk = Desk::new(NONCE);
    let mut labels: Vec<String> = POOL_ACCOUNTS
        .iter()
        .map(|pool| format!("pool/{}", pool.key()))
        .collect();
    labels.extend(donation_labels());
    let order = |label: &String| address(&format!("{label}/account"));
    let slot = |label: &String| labels.iter().position(|l| l == label).expect("a label");
    let mut sorted = labels.clone();
    sorted.sort_by_key(order);
    let (first, second) = (&sorted[0], &sorted[1]);
    let members = vec![
        format!("{first}/account"),
        format!("{second}/member/1"),
        format!("{second}/member/2"),
    ];
    let mut inputs = world.inputs.clone();
    inputs.pool_conversions[slot(second)] = desk.conversion(second, 2, &members);
    let output = build_distribution(&inputs, &world.plan, &fixture()).expect("it builds");
    verify_distribution(&output, &inputs, &world.plan, &fixture()).expect("it verifies");
    let answer = idref(&bundle(&inputs, &world.plan), "converted-key-as-member");
    assert_eq!(answer["refusal"], Value::Null, "{answer}");
    assert_eq!(
        answer["block"].as_str().expect("block"),
        hex::encode(&output.block.bytes)
    );
    assert_eq!(
        answer["genesisHash"].as_str().expect("hash"),
        hex::encode(&output.genesis_hash)
    );
}

#[test]
fn the_validator_count_and_the_seat_count_are_judged() {
    let world = world();
    let mut short = world.inputs.clone();
    short.validator_requests.pop();
    assert_eq!(build_code(&short, &world.plan), "genesis_validator_count");
    let mut few = world.inputs.clone();
    few.milestones = milestones(3);
    assert_eq!(build_code(&few, &world.plan), "distribution_validators");
}

#[test]
fn only_section_4_7_types_are_admitted() {
    // The production signer, under the ceremony scope and the rules of height 1, will not make a
    // transaction of another type: there is no request to put in a slot.
    let desk = Desk::new(NONCE);
    let key = secret("validator/6/account");
    let builder = Builder::new(
        Address::from_public_key(&public_key_of(&key)),
        1,
        Amount::ZERO,
        &desk.scope,
        &desk.rules,
    );
    let transfer = builder
        .transfer(&[(
            Address::from_bytes(raw_address("anyone")),
            Amount::new(ONE_ROOT),
        )])
        .expect("a body");
    let refused = builder.sign(
        &transfer,
        &[MemberKey {
            member: 0,
            secret: &key,
        }],
    );
    assert!(
        refused.is_err(),
        "a transfer is not made under the rules of height 1"
    );
}

// ---- the independent reference ----------------------------------------------------------------

fn bundle(inputs: &GenesisInputs, plan: &DistributionPlan) -> Value {
    let hexes =
        |list: Vec<&Vec<u8>>| -> Vec<String> { list.into_iter().map(|b| hex::encode(b)).collect() };
    let donations: Vec<String> = donation_labels()
        .iter()
        .map(|label| hex::encode(&donation_account(label)))
        .collect();
    json!({
        "format": plan.profile.format,
        "chainId": inputs.network.chain_id,
        "hrp": inputs.network.hrp.as_str(),
        "networkName": inputs.network.name,
        "epoch": inputs.network.epoch_seconds,
        "nonce": hex::encode(&inputs.ceremony_nonce),
        "donations": donations,
        "pools": plan.accounts.iter()
            .map(|(pool, account)| (pool.key().to_owned(), json!(hex::encode(account))))
            .collect::<serde_json::Map<String, Value>>(),
        "lines": plan.lines.iter().map(|l| json!({
            "pool": l.pool.key(), "recipient": hex::encode(&l.recipient), "amount": l.amount.to_string()
        })).collect::<Vec<_>>(),
        "conversions": hexes(inputs.pool_conversions.iter().map(|t| &t.0).collect()),
        "names": hexes(inputs.names.iter().map(|t| &t.0).collect()),
        "validators": hexes(inputs.validator_requests.iter().map(|r| &r.0.0).collect()),
        "exclusion": inputs.excluded_keys.as_ref().map(|list| json!({
            "keyIds": list.key_ids.iter().map(|k| hex::encode(k)).collect::<Vec<_>>(),
            "addresses": list.addresses.iter().map(|k| hex::encode(k)).collect::<Vec<_>>(),
        })),
    })
}

fn run_idref_command(
    program: &str,
    bundle_path: &std::path::Path,
) -> Result<std::process::Output, String> {
    Command::new(program)
        .args(["-B", "-m", "idref.genesis", "distribution"])
        .arg(bundle_path)
        .current_dir(format!("{ROOT}/tools/idref"))
        .output()
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => format!(
                "{program} is required to run idref differential tests in heartwood-crypto (--all-features); install python3 and ensure it is on PATH ({err})"
            ),
            _ => format!("failed to execute {program}: {err}"),
        })
}

#[test]
fn missing_python3_reports_actionable_error() {
    let err = run_idref_command(
        "heartwood-nonexistent-python3-bin",
        std::path::Path::new("bundle.json"),
    )
    .expect_err("missing interpreter must return actionable error");
    assert!(err.contains("install python3"), "unexpected error: {err}");
}

/// idref's answer for `bundle`: run as the reference runs, from its own directory.
fn idref(bundle: &Value, name: &str) -> Value {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("heartwood-idref-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = dir.join("bundle.json");
    std::fs::write(&path, bundle.to_string()).expect("the bundle");
    let output = run_idref_command("python3", &path).unwrap_or_else(|msg| panic!("{msg}"));
    let _ = std::fs::remove_dir_all(&dir);
    // Status 0: the bundle built; 1: a refusal, printed as {"refusal": code}; anything else is a failure.
    let answer: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("idref failed: {}", String::from_utf8_lossy(&output.stderr)));
    let refused = answer.get("refusal").is_some();
    assert_eq!(output.status.code(), Some(i32::from(refused)), "{answer}");
    answer
}

#[test]
fn idref_rebuilds_the_distribution_genesis_to_the_same_bytes() {
    let world = world();
    let answer = idref(&bundle(&world.inputs, &world.plan), "same");
    assert_eq!(answer["refusal"], Value::Null, "{answer}");
    assert_eq!(
        answer["block"].as_str().expect("block"),
        hex::encode(&world.output.block.bytes)
    );
    assert_eq!(
        answer["genesisHash"].as_str().expect("hash"),
        hex::encode(&world.output.genesis_hash)
    );
    assert_eq!(
        answer["ceremonyId"].as_str().expect("ceremony"),
        hex::encode(&world.output.ceremony_id)
    );
    assert_eq!(answer["transactions"], 64);
}

#[test]
fn a_pool_or_donation_account_registering_a_name_or_a_validator_is_refused_by_both_sides() {
    // PROVISIONAL (pool-account-registrations): the requests are well formed and signed by two of
    // the three members of the converted account; the profile refuses them by the sender.
    let world = world();
    let desk = Desk::new(NONCE);
    for (name, label) in [
        ("pool-name", "pool/developer"),
        ("donation-name", "donation/1"),
    ] {
        let mut inputs = world.inputs.clone();
        inputs
            .names
            .push(desk.by_two_members(label, |b| b.name_register("treasuryname").expect("a name")));
        both_refuse(name, &inputs, &world.plan, "protocol_account_registration");
    }
    for (name, label) in [
        ("pool-validator", "pool/security"),
        ("donation-validator", "donation/0"),
    ] {
        let mut inputs = world.inputs.clone();
        inputs
            .validator_requests
            .push(SignedRegistration(desk.by_two_members(label, |b| {
                let c = b
                    .prove(KeyRole::Consensus, &secret("extra/consensus"))
                    .expect("proof");
                let n = b
                    .prove(KeyRole::Node, &secret("extra/node"))
                    .expect("proof");
                b.validator_register(Some("treasuryone"), c, n)
                    .expect("a registration")
            })));
        both_refuse(name, &inputs, &world.plan, "protocol_account_registration");
    }
}

/// Rust and the reference give the same refusal `code` for `inputs` and `plan`.
fn both_refuse(name: &str, inputs: &GenesisInputs, plan: &DistributionPlan, code: &str) {
    assert_eq!(build_code(inputs, plan), code, "Rust: {name}");
    let answer = idref(&bundle(inputs, plan), name);
    assert_eq!(answer["refusal"].as_str(), Some(code), "reference: {name}");
}

#[test]
fn idref_refuses_what_the_policy_refuses() {
    let world = world();
    let desk = Desk::new(NONCE);
    let (inputs, plan) = (&world.inputs, &world.plan);
    let paying = |pool: Pool, recipient: [u8; 32], whole_root: u128| {
        let mut paid = plan.clone();
        paid.lines.push(PoolLine {
            pool,
            recipient,
            amount: whole_root * ONE_ROOT,
        });
        paid
    };
    let seeds = fixture();

    let mut missing = inputs.clone();
    missing.pool_conversions.pop();
    both_refuse("missing", &missing, plan, "conversion_missing");

    let mut wrong = inputs.clone();
    wrong.pool_conversions[7] = desk.conversion(
        "donation/1",
        1,
        &(0..3)
            .map(|i| format!("donation/1/member/{i}"))
            .collect::<Vec<_>>(),
    );
    both_refuse("wrong", &wrong, plan, "conversion_threshold");

    both_refuse(
        "paid",
        inputs,
        &paying(Pool::Security, address("donation/0/account"), 1),
        "donation_allocated",
    );

    let mut listed = inputs.clone();
    listed.excluded_keys = Some(KeyExclusionList {
        key_ids: vec![public_key_of(&secret("validator/3/consensus")).key_id().0],
        addresses: vec![],
    });
    both_refuse("listed", &listed, plan, "excluded_key");

    // The keys of the public development seed fixture, of every role.
    for (name, seed) in [
        ("fixture-consensus", &seeds.validators[0].consensus),
        ("fixture-node", &seeds.validators[1].node),
        ("fixture-account", &seeds.accounts[1].seed),
    ] {
        let recipient = *devnet::address_of_seed(seed).as_bytes();
        both_refuse(
            name,
            inputs,
            &paying(Pool::Participation, recipient, 1),
            "devnet_fixture_key",
        );
    }

    // A validator key equal to an account key: its own, and a line to another validator's node key.
    let mut own = inputs.clone();
    own.validator_requests[0] = desk.registration(
        "validator/0/account",
        &validator_name(0),
        "validator/0/account",
        "validator/0/node",
    );
    both_refuse("own-key", &own, plan, "key_equals_account_key");
    both_refuse(
        "node-address",
        inputs,
        &paying(Pool::Participation, address("validator/5/node"), 1),
        "key_equals_account_key",
    );

    let mut same = plan.clone();
    same.accounts[1].1 = address("donation/0/account");
    both_refuse("same", inputs, &same, "donation_not_distinct");

    let mut extra = inputs.clone();
    extra.pool_conversions.push(desk.two_of_three("stranger"));
    both_refuse("extra", &extra, plan, "conversion_extra");

    let mut twice = inputs.clone();
    twice
        .pool_conversions
        .push(desk.two_of_three("pool/developer"));
    both_refuse("twice", &twice, plan, "conversion_duplicate");

    both_refuse(
        "overdrawn",
        inputs,
        &paying(
            Pool::Participation,
            raw_address("participant/9"),
            17_000_000,
        ),
        "pool_overdrawn",
    );
    // A pool that takes no lines, and a pool that version 2 does not have.
    for (name, pool) in [("not-chargeable", Pool::Campaigns), ("no-pool", Pool::Team)] {
        both_refuse(
            name,
            inputs,
            &paying(pool, raw_address("participant/8"), 1),
            "pool_not_chargeable",
        );
    }

    let mut short = plan.clone();
    short.accounts.pop();
    both_refuse("account-missing", inputs, &short, "pool_account_missing");

    // The order of the checks of the plan: an account for a pool that has none (version 2 has no team
    // pool), then a pool or an address twice, then a missing account, whatever the order of the
    // entries.
    let mut shared = plan.clone();
    shared.accounts[1].1 = shared.accounts[0].1;
    both_refuse("shared", inputs, &shared, "pool_account_duplicate");
    let mut shared_and_missing = shared.clone();
    shared_and_missing
        .accounts
        .retain(|(pool, _)| *pool != Pool::Community);
    both_refuse(
        "shared-and-missing",
        inputs,
        &shared_and_missing,
        "pool_account_duplicate",
    );
    let mut shared_and_unexpected = shared.clone();
    shared_and_unexpected
        .accounts
        .push((Pool::Team, raw_address("team/account")));
    both_refuse(
        "shared-and-unexpected",
        inputs,
        &shared_and_unexpected,
        "pool_account_unexpected",
    );
    let mut unexpected = plan.clone();
    unexpected
        .accounts
        .push((Pool::Team, raw_address("team/account")));
    both_refuse("unexpected", inputs, &unexpected, "pool_account_unexpected");

    // A line of 0, and two lines of 2^127 base units each, which sum beyond a u128.
    let line = |recipient: &str, amount: u128| PoolLine {
        pool: Pool::Participation,
        recipient: raw_address(recipient),
        amount,
    };
    let mut zero = plan.clone();
    zero.lines.push(line("participant/7", 0));
    both_refuse("zero", inputs, &zero, "amount_zero");
    let mut huge = plan.clone();
    huge.lines.push(line("participant/8", 1 << 127));
    huge.lines.push(line("participant/9", 1 << 127));
    both_refuse("overflow", inputs, &huge, "amount_overflow");
}

#[test]
fn a_converted_key_named_again_as_a_member_builds_alike_and_is_no_validator_key() {
    // The donation account converts naming the Developer pool's account key (converted away) as a
    // member: accepted, and the reference builds the same block. The same key as the consensus key
    // of a validator is `key_equals_account_key` in the profile, on both sides, before the builder's
    // `key_in_use` is reached.
    let world = world();
    let desk = Desk::new(NONCE);
    let (inputs, plan) = (&world.inputs, &world.plan);
    let members = [
        "pool/developer/account".to_owned(),
        "donation/1/member/1".to_owned(),
        "donation/1/member/2".to_owned(),
    ];
    let mut named = inputs.clone();
    named.pool_conversions[7] = desk.conversion("donation/1", 2, &members);
    let output = build_distribution(&named, plan, &fixture()).expect("the member is free");
    let answer = idref(&bundle(&named, plan), "named-again");
    assert_eq!(answer["refusal"], Value::Null, "{answer}");
    assert_eq!(
        answer["block"].as_str().expect("block"),
        hex::encode(&output.block.bytes),
        "the same block"
    );
    assert_ne!(output.block.bytes, world.output.block.bytes);
    let mut used = named.clone();
    used.validator_requests[3] = desk.registration(
        "validator/3/account",
        &validator_name(3),
        "pool/developer/account",
        "validator/3/node",
    );
    both_refuse("named-then-used", &used, plan, "key_equals_account_key");
}

/// Rust and the reference give the same refusal when the milestones configure `seats` validators and
/// `donations` donation accounts.
fn both_refuse_configured(
    name: &str,
    seats: u8,
    donations: &[[u8; 32]],
    plan: &DistributionPlan,
    code: &str,
) {
    let world = world();
    let mut inputs = world.inputs.clone();
    let mut value: Value =
        serde_json::from_str(&devnet::milestones_json(&fixture(), Hrp::Tice, seats).expect("m"))
            .expect("json");
    let mut sorted = donations.to_vec();
    sorted.sort();
    value["milestones"][0]["donations"] = sorted
        .iter()
        .map(|a| json!({"address": Address::from_bytes(*a).to_text(Hrp::Tice), "basisPoints": 500}))
        .collect();
    inputs.milestones = Milestones::load(&value.to_string(), Hrp::Tice).expect("milestones load");
    assert_eq!(build_code(&inputs, plan), code, "Rust: {name}");
    let mut given = bundle(&inputs, plan);
    given["donations"] = json!(sorted.iter().map(|a| hex::encode(a)).collect::<Vec<_>>());
    given["config"] = json!({
        "activeValidators": seats,
        "donations": sorted.iter().map(|a| json!([hex::encode(a), 500])).collect::<Vec<_>>(),
    });
    let answer = idref(&given, name);
    assert_eq!(answer["refusal"].as_str(), Some(code), "reference: {name}");
}

#[test]
fn idref_refuses_the_seat_count_and_the_donation_count_of_the_milestones() {
    let world = world();
    let two: Vec<[u8; 32]> = donation_labels()
        .iter()
        .map(|l| donation_account(l))
        .collect();
    both_refuse_configured("seats", 3, &two, &world.plan, "distribution_validators");
    let mut three = two.clone();
    three.push(raw_address("donation/extra"));
    both_refuse_configured(
        "donations",
        53,
        &three,
        &world.plan,
        "distribution_donations",
    );
}

// ---- the versions of the profile ---------------------------------------------------------------

/// The rehearsal inputs with another chain id and address prefix. The version is judged before the
/// ceremony and the signatures, so the requests are not signed again.
fn inputs_on(chain_id: u64, hrp: Hrp) -> GenesisInputs {
    let mut inputs = world().inputs.clone();
    inputs.network.chain_id = chain_id;
    inputs.network.hrp = hrp;
    inputs
}

/// The reference rebuilds `output` from `inputs` and `plan`: the same block and the same hash.
fn reference_rebuilds(
    name: &str,
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
    output: &GenesisOutput,
) {
    let answer = idref(&bundle(inputs, plan), name);
    assert_eq!(answer["refusal"], Value::Null, "{name}: {answer}");
    assert_eq!(answer["block"], hex::encode(&output.block.bytes), "{name}");
    assert_eq!(
        answer["genesisHash"],
        hex::encode(&output.genesis_hash),
        "{name}"
    );
}

#[test]
fn version_1_builds_no_new_genesis() {
    let plan = distribution_v1::plan();
    for (chain_id, hrp) in [(27_668, Hrp::Tice), (17_668, Hrp::Tice), (7_668, Hrp::Ice)] {
        assert_eq!(
            build_code(&inputs_on(chain_id, hrp), &plan),
            "distribution_profile",
            "{chain_id}"
        );
    }
    // The plan is judged before its version.
    let mut short = plan.clone();
    short.accounts.pop();
    assert_eq!(build_code(&world().inputs, &short), "pool_account_missing");
}

#[test]
fn version_1_is_no_distribution_of_mainnet() {
    // The chain id of mainnet or its address prefix is enough. The policy, the verification and the
    // reference refuse it alike.
    let plan = distribution_v1::plan();
    for (name, chain_id, hrp) in [
        ("mainnet", 7_668, Hrp::Ice),
        ("mainnet-chain-id", 7_668, Hrp::Tice),
        ("mainnet-prefix", 27_668, Hrp::Ice),
    ] {
        let inputs = inputs_on(chain_id, hrp);
        let judged = check_policy(&inputs, &plan, &fixture()).unwrap_err();
        assert_eq!(judged.code(), "distribution_profile", "{name}");
        let verified = verify_distribution(&world().output, &inputs, &plan, &fixture());
        assert_eq!(
            verified.unwrap_err().code(),
            "distribution_profile",
            "{name}"
        );
        let answer = idref(&bundle(&inputs, &plan), name);
        assert_eq!(answer["refusal"], "distribution_profile", "{name}");
    }
}

#[test]
fn version_2_builds_and_verifies_under_the_chain_id_and_the_prefix_of_mainnet() {
    // The keys, the names and the lines are the synthetic ones of the rehearsal.
    let network = Network {
        chain_id: 7_668,
        hrp: Hrp::Ice,
        ..network()
    };
    let plan = &world().plan;
    let desk = Desk::on(&network, NONCE);
    let inputs = GenesisInputs {
        network,
        ..inputs_for(&desk, plan)
    };
    let output = build_distribution(&inputs, plan, &fixture()).expect("it builds");
    verify_distribution(&output, &inputs, plan, &fixture()).expect("it verifies");
    reference_rebuilds("version-2-mainnet", &inputs, plan, &output);
}

/// The manifest's `distribution` digest of `distribution_v1::plan`: the labels, the accounts and the
/// amounts of the pools in their order, then the bound lines.
const V1_DISTRIBUTION: &str = "7219d828474138839789cbd2bbaa3f3e4df89c1e1eb336aa683f562657144224";

/// The genesis hash of `distribution_v1::world` on the rehearsal network, and with the chain id of the
/// public test network.
const V1_GENESIS_HASHES: [(u64, &str); 2] = [
    (
        27_668,
        "31507ba6a309333e3fdb13bf01cf1b4d09d235287969e41d231ec4a0aa3b8c4e",
    ),
    (
        17_668,
        "7c25632b67b3340cc3563bce4ca247a9ea0020002688f9112a634ca5f5bb44ba",
    ),
];

#[test]
fn a_genesis_of_format_1_keeps_its_hash_and_its_digest_and_verifies() {
    // The public test network was started from a genesis of this format. Another value here means that
    // such a genesis no longer verifies. The reference rebuilds the same block.
    let mut found = Vec::new();
    for (chain_id, _) in V1_GENESIS_HASHES {
        let world = distribution_v1::world(distribution_v1::network_of(chain_id));
        verify_distribution(&world.output, &world.inputs, &world.plan, &fixture())
            .unwrap_or_else(|error| panic!("{chain_id}: {error}"));
        reference_rebuilds(
            &format!("format-1-{chain_id}"),
            &world.inputs,
            &world.plan,
            &world.output,
        );
        let mut entries = world.output.manifest.inputs.iter();
        let digest = entries.find(|entry| entry.name == "distribution");
        found.push((
            chain_id,
            digest.expect("the entry").sha256.clone(),
            hex::encode(&world.output.genesis_hash),
        ));
    }
    let kept = V1_GENESIS_HASHES
        .map(|(chain_id, hash)| (chain_id, V1_DISTRIBUTION.to_owned(), hash.to_owned()));
    assert_eq!(found, kept);
}
