//! The genesis builder: the development profile against the stored vector, the distribution path
//! against the stored `I10` records, and the builder's refusals with their codes.
//!
//! Every input here is well formed and correctly signed: the requests are made by the production
//! builders (or are stored vector records, which hold valid signatures only) for the ceremony they
//! are used in. The refusals are those of the content: a type outside the list, a sum, a count, an
//! order, a fee, a name, a key reused or on the exclusion list. No signature, proof or byte of a
//! block is altered, and no request is signed for another ceremony: those cases are kept apart
//! and are run by hand.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use heartwood_crypto::blocks::{decode_genesis_block, header_id};
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{
    DistributionLine, DistributionSpec, GenesisError, GenesisInputs, GenesisOutput, GenesisProfile,
    KeyExclusionList, PoolSpec, SignedRegistration, SignedTransaction, build, verify,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_crypto::validation::names::NameRules;
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{Address, Amount, ChainIdentity, Hrp, KeyRole, SigningContext, hex};
use serde_json::Value;

type Tx = Transaction<Operation>;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const NONCE: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const ONE_ROOT: u128 = 1_000_000_000_000_000_000;

fn read(path: &str) -> String {
    let path = format!("{ROOT}/{path}");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn seeds() -> DevnetSeeds {
    DevnetSeeds::parse(&read("tools/devnet-fixtures/devnet-seeds.json")).expect("the fixture")
}

fn network(name: &str, chain_id: u64) -> Network {
    let text = format!(
        r#"{{"name": "{name}", "chainId": {chain_id}, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {{"symbol": "ROOT", "decimals": 18}},
        "slip44": 1, "ports": {{"p2p": 27668, "api": 27669, "indexer": 27670}}}}"#
    );
    Network::load(&text).expect("a network")
}

fn milestones(seats: u8) -> Milestones {
    let text = devnet::milestones_json(&seeds(), Hrp::Tice, seats).expect("milestones");
    Milestones::load(&text, Hrp::Tice).expect("the development milestones load")
}

fn devnet_inputs(seats: u8) -> GenesisInputs {
    GenesisInputs {
        network: network("iceroot-devnet", 27_668),
        milestones: milestones(seats),
        profile: GenesisProfile::Devnet(DevnetSpec { seeds: seeds() }),
        ceremony_nonce: NONCE,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    }
}

/// The development genesis of `seats` seats, built once per count.
fn devnet(seats: u8) -> (GenesisInputs, GenesisOutput) {
    static BUILT: OnceLock<Mutex<HashMap<u8, (GenesisInputs, GenesisOutput)>>> = OnceLock::new();
    let mut built = BUILT.get_or_init(Mutex::default).lock().expect("lock");
    built
        .entry(seats)
        .or_insert_with(|| {
            let inputs = devnet_inputs(seats);
            let output = build(&inputs).expect("the development genesis builds");
            (inputs, output)
        })
        .clone()
}

fn refusal(result: Result<GenesisOutput, GenesisError>) -> String {
    match result {
        Err(error) => error.code().to_owned(),
        Ok(_) => "accepted".to_owned(),
    }
}

// ---- the development profile ------------------------------------------------------------------

#[test]
fn the_development_genesis_equals_the_stored_vector() {
    let vector: Value = serde_json::from_str(&read("vectors/id/genesis/devnet-53.json")).unwrap();
    let (inputs, output) = devnet(53);
    assert_eq!(inputs.network.epoch_seconds, 1_767_225_600);
    assert_eq!(
        hex::encode(&output.ceremony_id),
        vector["ceremony_id"].as_str().unwrap()
    );
    assert_eq!(output.block.bytes.len(), 842_247);
    assert_eq!(
        output.block.bytes.len(),
        vector["block_length"].as_u64().unwrap() as usize
    );
    assert_eq!(
        hex::encode(&output.genesis_hash),
        vector["genesis_hash"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&output.block.bytes),
        vector["block"].as_str().unwrap(),
        "the block bytes"
    );
    assert_eq!(output.block.header.number_of_transactions, 54);
    assert_eq!(output.block.header.payload_length, 841_779);
    verify(&output, &inputs).expect("the build verifies");
}

#[test]
fn a_small_development_genesis_is_reproducible_and_verifies() {
    let (inputs, first) = devnet(3);
    let second = build(&inputs).expect("a second build");
    assert_eq!(second, first, "the same inputs give the same bytes");
    assert_eq!(first.block.header.number_of_transactions, 4);
    assert_eq!(first.block.header.height, 1);
    assert_eq!(first.block.header.previous_block, first.ceremony_id);
    assert_eq!(first.genesis_hash, *first.block.id.as_bytes());
    verify(&first, &inputs).expect("verifies");
    // The pinned hash, once written into network.json, still verifies.
    let mut pinned = inputs.clone();
    pinned.network.genesis_hash = Some(first.genesis_hash);
    verify(&first, &pinned).expect("verifies against the pinned hash");
    assert!(first.manifest.same_as(&build(&pinned).unwrap().manifest));
}

#[test]
fn the_manifest_lists_every_input_and_output() {
    let (inputs, output) = devnet(3);
    let names: Vec<&str> = output
        .manifest
        .inputs
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["network", "milestones", "devnet-seeds", "ceremony-nonce"]
    );
    let outputs: Vec<&str> = output
        .manifest
        .outputs
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        outputs,
        [
            "genesis-hash",
            "ceremony-id",
            "block-sha256",
            "payload-root",
            "witness-root"
        ]
    );
    assert_eq!(output.manifest.ceremony_nonce, inputs.ceremony_nonce);
    assert_eq!(
        output.manifest.outputs[0].sha256,
        hex::encode(&output.genesis_hash)
    );
    let text = output.manifest.to_json().unwrap();
    assert!(text.contains("heartwood-genesis-manifest/1"));
}

#[test]
fn another_nonce_is_another_genesis_and_does_not_verify_against_the_first() {
    let (inputs, output) = devnet(3);
    let mut other = inputs.clone();
    other.ceremony_nonce = [9; 32];
    let rebuilt = build(&other).expect("builds");
    assert_ne!(rebuilt.genesis_hash, output.genesis_hash);
    assert_ne!(rebuilt.ceremony_id, output.ceremony_id);
    // The first block carries the first ceremony id: against the second inputs it names the
    // header's `previous_block`.
    let error = verify(&output, &other).expect_err("another ceremony");
    assert_eq!(error.code(), "bad_previous");
}

#[test]
fn a_hash_pinned_in_network_json_that_is_not_the_blocks_is_refused() {
    let (inputs, output) = devnet(3);
    let mut wrong = inputs.clone();
    wrong.network.genesis_hash = Some([7; 32]);
    assert_eq!(
        verify(&output, &wrong).unwrap_err().code(),
        "genesis_hash_mismatch"
    );
}

#[test]
fn the_decoded_block_is_a_genesis_block_of_the_four_groups_in_order() {
    let (_, output) = devnet(3);
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).expect("decodes");
    assert_eq!(header_id(&block.header).unwrap(), output.block.id);
    let rules = TxRules::default().for_genesis();
    let kinds: Vec<&str> = block
        .transactions
        .iter()
        .map(|bytes| {
            Tx::decode(bytes, &rules)
                .expect("a transaction")
                .type_name()
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "GENESIS_ISSUE",
            "VALIDATOR_REGISTER",
            "VALIDATOR_REGISTER",
            "VALIDATOR_REGISTER"
        ]
    );
    // Senders of group 4 are strictly ascending.
    let senders: Vec<[u8; 32]> = block.transactions[1..]
        .iter()
        .map(|bytes| Tx::decode(bytes, &rules).unwrap().unsigned().sender)
        .collect();
    assert!(senders.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn more_seats_than_the_fixture_holds_are_refused() {
    let mut inputs = devnet_inputs(3);
    let mut short = seeds();
    short.validators.truncate(2);
    inputs.profile = GenesisProfile::Devnet(DevnetSpec { seeds: short });
    assert_eq!(refusal(build(&inputs)), "genesis_validator_count");
}

#[test]
fn the_development_profile_takes_no_requests() {
    let (_, output) = devnet(3);
    let mut inputs = devnet_inputs(3);
    let (_, requests) = split(&output);
    inputs.validator_requests = requests;
    assert_eq!(refusal(build(&inputs)), "genesis_order");
}

#[test]
fn the_fixture_reader_names_what_it_refuses() {
    for (text, why) in [
        ("{}", "no format"),
        (
            r#"{"format": "other/1", "accounts": [], "validators": []}"#,
            "another format",
        ),
        (
            r#"{"format": "idref-devnet-seeds/1", "accounts": [], "validators": []}"#,
            "no accounts",
        ),
    ] {
        assert_eq!(
            DevnetSeeds::parse(text).unwrap_err().code(),
            "bad_fixture",
            "{why}"
        );
    }
    let read_back = DevnetSeeds::parse(&read("tools/devnet-fixtures/devnet-seeds.json")).unwrap();
    assert_eq!(read_back.validators.len(), 53);
    assert_eq!(read_back.validators[0].name, "validatoraa");
    assert_eq!(read_back.validators[52].name, "validatorca");
    assert_eq!(read_back.accounts[0].path, "m/44'/1'/0'/0'/0'");
}

// ---- the distribution path ----------------------------------------------------------------------

/// The issuance lines and the registrations of a built block, as a distribution profile takes them.
fn split(output: &GenesisOutput) -> (Vec<DistributionLine>, Vec<SignedRegistration>) {
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).expect("decodes");
    let rules = TxRules::default().for_genesis();
    let mut lines = Vec::new();
    let mut requests = Vec::new();
    for bytes in &block.transactions {
        let tx = Tx::decode(bytes, &rules).expect("a transaction");
        match &tx.unsigned().operation {
            Operation::GenesisIssue(record) => {
                lines.extend(record.lines.iter().map(|line| DistributionLine {
                    recipient: line.recipient,
                    amount: line.amount,
                }))
            }
            _ => requests.push(SignedRegistration(SignedTransaction(bytes.to_vec()))),
        }
    }
    (lines, requests)
}

/// The inputs of a distribution profile that holds the same genesis as the development one.
fn distribution_of(seats: u8) -> GenesisInputs {
    let (mut inputs, output) = devnet(seats);
    let (lines, requests) = split(&output);
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines,
    });
    inputs.validator_requests = requests;
    inputs
}

#[test]
fn a_distribution_of_the_same_lines_and_requests_rebuilds_the_same_block() {
    let (_, devnet_output) = devnet(3);
    let inputs = distribution_of(3);
    let output = build(&inputs).expect("the distribution builds");
    assert_eq!(output.block.bytes, devnet_output.block.bytes);
    assert_eq!(output.genesis_hash, devnet_output.genesis_hash);
    let names: Vec<&str> = output
        .manifest
        .inputs
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "network",
            "milestones",
            "distribution",
            "ceremony-nonce",
            "validator-request/0",
            "validator-request/1",
            "validator-request/2"
        ]
    );
    verify(&output, &inputs).expect("verifies");
}

/// An `I10` record's inputs as a distribution profile: the issuance records give the lines, every
/// other transaction goes to the slot of its kind (anything else to the names).
fn record_inputs(record: &Value) -> GenesisInputs {
    let input = &record["input"];
    let chain_id: u64 = input["chain_id"]
        .as_u64()
        .or_else(|| input["chain_id"].as_str()?.parse().ok())
        .unwrap();
    let rules = TxRules::default().for_genesis();
    let mut inputs =
        devnet_inputs(u8::try_from(input["active_validators"].as_u64().unwrap()).unwrap());
    inputs.network = network(input["network_name"].as_str().unwrap(), chain_id);
    inputs.network.epoch = format_epoch(input["epoch"].as_u64().unwrap());
    inputs.network.epoch_seconds = u32::try_from(input["epoch"].as_u64().unwrap()).unwrap();
    inputs.ceremony_nonce = hex::decode_array::<32>(input["nonce"].as_str().unwrap()).unwrap();
    let mut lines = Vec::new();
    for text in input["transactions"].as_array().unwrap() {
        let bytes = hex::decode(text.as_str().unwrap()).unwrap();
        let request = SignedTransaction(bytes.clone());
        match Tx::decode(&bytes, &rules).map(|tx| tx.unsigned().operation.clone()) {
            Ok(Operation::GenesisIssue(issue)) => {
                lines.extend(issue.lines.iter().map(|l| DistributionLine {
                    recipient: l.recipient,
                    amount: l.amount,
                }))
            }
            Ok(Operation::ValidatorRegister(_)) => {
                inputs.validator_requests.push(SignedRegistration(request));
            }
            Ok(Operation::MultisigRegister(_)) => inputs.pool_conversions.push(request),
            _ => inputs.names.push(request),
        }
    }
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines,
    });
    inputs
}

/// `1767225600` as `2026-01-01T00:00:00Z`, for the epochs the stored records use.
fn format_epoch(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn i10() -> Vec<Value> {
    read("vectors/id/I10.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record.get("meta").is_none())
        .collect()
}

#[test]
fn the_stored_genesis_build_records_rebuild_to_their_blocks() {
    selftest::run().unwrap();
    let mut built = 0;
    for record in i10() {
        if record["op"] != "genesis_build" || record["input"].get("transactions").is_none() {
            continue;
        }
        let inputs = record_inputs(&record);
        let output = build(&inputs).unwrap_or_else(|e| panic!("{}: {e}", record["note"]));
        assert_eq!(
            hex::encode(&output.block.bytes),
            record["output"]["block"].as_str().unwrap(),
            "{}",
            record["note"]
        );
        assert_eq!(
            hex::encode(&output.genesis_hash),
            record["output"]["block_id"].as_str().unwrap(),
            "{}",
            record["note"]
        );
        verify(&output, &inputs).unwrap();
        built += 1;
    }
    assert!(built >= 7, "{built} records");
}

#[test]
fn the_stored_refusal_records_the_builder_judges_give_their_codes() {
    selftest::run().unwrap();
    // The records whose defect is in the issuance record itself (a repeated or zero line, a record
    // after a registration) are the decoder's and the processor's: the builder makes its own
    // issuance records and takes none.
    let judged = [
        "genesis refused: transfer in genesis",
        "genesis refused: burn in genesis",
        "genesis refused: supply short",
        "genesis refused: supply over",
        "genesis refused: no validator",
        "genesis refused: two validators",
        "genesis refused: fee nonzero",
        "genesis refused: reserved name",
    ];
    let mut seen = 0;
    for record in i10() {
        let note = record["note"].as_str().unwrap_or_default().to_owned();
        if record["op"] != "genesis_refusal" || !judged.contains(&note.as_str()) {
            continue;
        }
        let expected = record["output"]["refusal"].as_str().unwrap();
        let inputs = record_inputs(&record);
        assert_eq!(refusal(build(&inputs)), expected, "{note}");
        seen += 1;
    }
    assert_eq!(seen, judged.len());
}

// ---- requests the builder is given ----------------------------------------------------------------

fn address_of(secret: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(secret))
}

/// The scope the requests of `inputs` are signed in.
fn scope_of(inputs: &GenesisInputs, output: &GenesisOutput) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: inputs.network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(output.ceremony_id),
    }
}

/// Requests with fresh keys for the ceremony of the 3-seat development genesis.
struct Desk {
    inputs: GenesisInputs,
    scope: SigningScope,
    plain: TxRules,
}

/// The rules the requests are made under: the default ones, with a vote that one entry can carry.
fn plain_rules() -> TxRules {
    let mut rules = TxRules::default();
    rules.votes.min_entries = 1;
    rules.votes.max_basis_points = 10_000;
    rules
}

fn desk() -> Desk {
    let (_, output) = devnet(3);
    let inputs = distribution_of(3);
    Desk {
        scope: scope_of(&inputs, &output),
        inputs,
        plain: plain_rules(),
    }
}

impl Desk {
    fn signed(
        &self,
        key: &AnySecretKey,
        nonce: u64,
        fee: u128,
        make: impl FnOnce(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    ) -> SignedTransaction {
        let builder = Builder::new(
            address_of(key),
            nonce,
            Amount::new(fee),
            &self.scope,
            &self.plain,
        );
        let unsigned = make(&builder);
        let tx = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: key,
                }],
            )
            .expect("signed");
        SignedTransaction(tx.bytes().to_vec())
    }

    fn name(&self, key: &AnySecretKey, nonce: u64, fee: u128, name: &str) -> SignedTransaction {
        self.signed(key, nonce, fee, |b| b.name_register(name).expect("a name"))
    }

    /// A validator registration by `account` with fresh consensus and node keys.
    fn registration(
        &self,
        account: &AnySecretKey,
        nonce: u64,
        name: Option<&str>,
        consensus: &AnySecretKey,
        node: &AnySecretKey,
    ) -> SignedRegistration {
        SignedRegistration(self.signed(account, nonce, 0, |b| {
            let c = b.prove(KeyRole::Consensus, consensus).expect("proof");
            let n = b.prove(KeyRole::Node, node).expect("proof");
            b.validator_register(name, c, n).expect("a registration")
        }))
    }
}

fn fresh() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap())
}

fn code(inputs: &GenesisInputs) -> String {
    refusal(build(inputs))
}

#[test]
fn a_type_outside_the_list_is_refused_in_any_slot() {
    let mut desk = desk();
    let key = fresh();
    let other = fresh();
    let transfer = desk.signed(&key, 1, 0, |b| {
        b.transfer(&[(address_of(&other), Amount::new(ONE_ROOT))])
            .expect("a transfer")
    });
    let burn = desk.signed(&key, 1, 0, |b| {
        b.burn(Amount::new(ONE_ROOT)).expect("a burn")
    });
    let vote = desk.signed(&key, 1, 0, |b| {
        b.vote(&[("validatoraa", 10_000)]).expect("a vote")
    });
    for (what, request) in [("transfer", transfer), ("burn", burn), ("vote", vote)] {
        desk.inputs.names = vec![request.clone()];
        assert_eq!(
            code(&desk.inputs),
            "genesis_type_not_allowed",
            "{what} as a name"
        );
        desk.inputs.names.clear();
        desk.inputs.pool_conversions = vec![request.clone()];
        assert_eq!(
            code(&desk.inputs),
            "genesis_type_not_allowed",
            "{what} as a conversion"
        );
        desk.inputs.pool_conversions.clear();
        desk.inputs
            .validator_requests
            .push(SignedRegistration(request));
        assert_eq!(
            code(&desk.inputs),
            "genesis_type_not_allowed",
            "{what} as a registration"
        );
        desk.inputs.validator_requests.pop();
    }
}

#[test]
fn an_issuance_record_is_not_a_request_and_a_request_has_its_slot() {
    let mut desk = desk();
    let (_, output) = devnet(3);
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).unwrap();
    desk.inputs.names = vec![SignedTransaction(block.transactions[0].to_vec())];
    assert_eq!(code(&desk.inputs), "genesis_type_not_allowed");
    // A name in the registrations' slot is in the wrong group.
    desk.inputs.names.clear();
    let name = desk.name(&fresh(), 1, 0, "teamone");
    desk.inputs
        .validator_requests
        .push(SignedRegistration(name));
    assert_eq!(code(&desk.inputs), "genesis_order");
}

fn lines_of(inputs: &mut GenesisInputs) -> &mut Vec<DistributionLine> {
    match &mut inputs.profile {
        GenesisProfile::Distribution(spec) => &mut spec.lines,
        GenesisProfile::Devnet(_) => panic!("a distribution"),
    }
}

#[test]
fn the_issuance_sum_the_lines_and_the_pools_are_judged() {
    let mut inputs = distribution_of(3);
    lines_of(&mut inputs)[0].amount += 1;
    assert_eq!(code(&inputs), "genesis_supply", "over");
    let mut inputs = distribution_of(3);
    lines_of(&mut inputs)[0].amount -= 1;
    assert_eq!(code(&inputs), "genesis_supply", "short");
    let mut inputs = distribution_of(3);
    lines_of(&mut inputs).pop();
    assert_eq!(code(&inputs), "genesis_supply", "a line fewer");
    let mut inputs = distribution_of(3);
    let first = lines_of(&mut inputs)[0].clone();
    lines_of(&mut inputs).push(first);
    assert_eq!(code(&inputs), "not_increasing", "an address twice");
    let mut inputs = distribution_of(3);
    lines_of(&mut inputs)[2].amount = 0;
    assert_eq!(code(&inputs), "amount_zero", "a line of 0");
    // A pool account that is also a line is an address issued to twice.
    let mut inputs = distribution_of(3);
    let first = lines_of(&mut inputs)[0].clone();
    if let GenesisProfile::Distribution(spec) = &mut inputs.profile {
        spec.pools.push(PoolSpec {
            name: "reserve".into(),
            account: first.recipient,
            amount: 1,
        });
    }
    assert_eq!(code(&inputs), "not_increasing", "a pool and a line");
    // The pools and the lines together make the supply.
    let mut inputs = distribution_of(3);
    let last = lines_of(&mut inputs).pop().expect("a line");
    if let GenesisProfile::Distribution(spec) = &mut inputs.profile {
        spec.pools.push(PoolSpec {
            name: "reserve".into(),
            account: last.recipient,
            amount: last.amount,
        });
    }
    assert_eq!(code(&inputs), "accepted", "the same supply in a pool");
}

#[test]
fn the_validator_count_is_judged_last() {
    let mut desk = desk();
    desk.inputs.validator_requests.pop();
    assert_eq!(code(&desk.inputs), "genesis_validator_count", "one fewer");
    let mut desk = self::desk();
    desk.inputs.validator_requests.clear();
    assert_eq!(code(&desk.inputs), "genesis_validator_count", "none");
    let mut desk = self::desk();
    let extra = desk.registration(&fresh(), 1, Some("extraone"), &fresh(), &fresh());
    desk.inputs.validator_requests.push(extra);
    assert_eq!(code(&desk.inputs), "genesis_validator_count", "one more");
}

#[test]
fn a_fee_and_the_order_of_a_group_are_judged() {
    let mut desk = desk();
    let key = fresh();
    desk.inputs.names = vec![desk.name(&key, 1, 1, "teamone")];
    assert_eq!(code(&desk.inputs), "genesis_fee");
    // Two names of one sender: the same sender twice in one group.
    desk.inputs.names = vec![
        desk.name(&key, 1, 0, "teamone"),
        desk.name(&key, 2, 0, "teamtwo"),
    ];
    assert_eq!(code(&desk.inputs), "genesis_order");
    // The collection order of the inputs does not change the block.
    let (one, two) = (fresh(), fresh());
    let (first, second) = (
        desk.name(&one, 1, 0, "teamone"),
        desk.name(&two, 1, 0, "teamtwo"),
    );
    desk.inputs.names = vec![first.clone(), second.clone()];
    let forward = build(&desk.inputs).expect("builds");
    desk.inputs.names = vec![second, first];
    let backward = build(&desk.inputs).expect("builds");
    assert_eq!(forward.block.bytes, backward.block.bytes);
}

#[test]
fn names_are_judged_by_the_rules_of_the_list_version() {
    let mut desk = desk();
    let rules = NameRules::for_version(1).unwrap();
    let banned = rules.banned()[0].to_owned();
    for (name, expected) in [("admin", "name_reserved"), (banned.as_str(), "name_banned")] {
        desk.inputs.names = vec![desk.name(&fresh(), 1, 0, name)];
        assert_eq!(code(&desk.inputs), expected, "{name}");
    }
    // The protected words are lifted at height 1.
    desk.inputs.names = vec![
        desk.name(&fresh(), 1, 0, "iceroot"),
        desk.name(&fresh(), 1, 0, "heartwood"),
    ];
    assert_eq!(code(&desk.inputs), "accepted", "the team's own names");
    // One name, two holders.
    desk.inputs.names = vec![
        desk.name(&fresh(), 1, 0, "teamone"),
        desk.name(&fresh(), 1, 0, "teamone"),
    ];
    assert_eq!(code(&desk.inputs), "name_taken");
    // A validator takes the name of a name request.
    let holder = fresh();
    desk.inputs.names = vec![desk.name(&holder, 1, 0, "validatoraa")];
    assert_eq!(code(&desk.inputs), "name_taken", "a validator's name");
}

#[test]
fn a_validator_names_itself_once_and_its_nonces_follow_its_transactions() {
    let mut desk = desk();
    let (account, consensus, node) = (fresh(), fresh(), fresh());
    // No name given and none held.
    let nameless = desk.registration(&account, 1, None, &consensus, &node);
    desk.inputs.validator_requests.push(nameless);
    assert_eq!(code(&desk.inputs), "name_missing");
    desk.inputs.validator_requests.pop();
    // A name held and a name given.
    desk.inputs.names = vec![desk.name(&account, 1, 0, "teamone")];
    let again = desk.registration(&account, 2, Some("teamtwo"), &consensus, &node);
    desk.inputs.validator_requests.push(again);
    assert_eq!(code(&desk.inputs), "name_given_but_held");
    desk.inputs.validator_requests.pop();
    // The second transaction of the sender has nonce 2.
    let same_nonce = desk.registration(&account, 1, None, &consensus, &node);
    desk.inputs.validator_requests.push(same_nonce);
    assert_eq!(code(&desk.inputs), "bad_nonce");
}

#[test]
fn keys_are_judged_against_the_others_of_the_block() {
    let mut desk = desk();
    // A consensus key that is another sender's account key.
    let holder = fresh();
    desk.inputs.names = vec![desk.name(&holder, 1, 0, "teamone")];
    let reuse = desk.registration(&fresh(), 1, Some("extraone"), &holder, &fresh());
    desk.inputs.validator_requests.push(reuse);
    assert_eq!(
        code(&desk.inputs),
        "key_in_use",
        "a consensus key that is an account key"
    );
    desk.inputs.validator_requests.pop();
    // A node key that is a member of a pool.
    let member = fresh();
    let pool = fresh();
    let members = [
        public_key_of(&member),
        public_key_of(&fresh()),
        public_key_of(&fresh()),
    ];
    desk.inputs.pool_conversions = vec![desk.signed(&pool, 1, 0, |b| {
        b.multisig_register(2, &members).expect("a conversion")
    })];
    let shared = desk.registration(&fresh(), 1, Some("extraone"), &fresh(), &member);
    desk.inputs.validator_requests.push(shared);
    assert_eq!(
        code(&desk.inputs),
        "key_in_use",
        "a node key that is a member"
    );
    desk.inputs.validator_requests.pop();
    // A member that is the converted account's own key.
    let own = [
        public_key_of(&pool),
        public_key_of(&fresh()),
        public_key_of(&fresh()),
    ];
    desk.inputs.pool_conversions = vec![desk.signed(&pool, 1, 0, |b| {
        b.multisig_register(2, &own).expect("a conversion")
    })];
    assert_eq!(code(&desk.inputs), "key_equals_account_key");
}

#[test]
fn the_exclusion_list_refuses_its_addresses_and_its_keys() {
    let mut inputs = distribution_of(3);
    let first_line = lines_of(&mut inputs)[0].recipient;
    inputs.excluded_keys = Some(KeyExclusionList {
        key_ids: Vec::new(),
        addresses: vec![first_line],
    });
    assert_eq!(code(&inputs), "excluded_key", "an allocation address");
    // The key of a validator, by its key id.
    let (seeds, key) = (seeds(), |seed: &[u8; 32]| {
        public_key_of(&AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(
            zeroize::Zeroizing::new(*seed),
        )))
    });
    let consensus = key(&seeds.validators[1].consensus).key_id().0;
    let mut inputs = distribution_of(3);
    inputs.excluded_keys = Some(KeyExclusionList {
        key_ids: vec![consensus],
        addresses: Vec::new(),
    });
    assert_eq!(code(&inputs), "excluded_key", "a consensus key");
    // The address of a validator's account.
    let sender = devnet::address_of_seed(&seeds.validators[2].account);
    let mut inputs = distribution_of(3);
    inputs.excluded_keys = Some(KeyExclusionList {
        key_ids: Vec::new(),
        addresses: vec![*sender.as_bytes()],
    });
    assert_eq!(code(&inputs), "excluded_key", "a sender");
    // A list of keys that are not in the block excludes nothing.
    let mut inputs = distribution_of(3);
    inputs.excluded_keys = Some(KeyExclusionList {
        key_ids: vec![[1; 32]],
        addresses: vec![[2; 32]],
    });
    assert_eq!(code(&inputs), "accepted");
    let output = build(&inputs).unwrap();
    assert!(
        output
            .manifest
            .inputs
            .iter()
            .any(|e| e.name == "exclusion-list")
    );
}

// ---- a genesis of all four groups --------------------------------------------------------------

/// Two seats, two pools (one converted to 2-of-3, which also holds a name signed by two of its
/// members), a validator that names itself first and one that names itself in its registration.
struct Whole {
    inputs: GenesisInputs,
    members: [AnySecretKey; 3],
    pool: AnySecretKey,
    desk: Desk,
}

fn whole() -> Whole {
    let mut inputs = devnet_inputs(2);
    let ceremony = heartwood_primitives::signing::ceremony_id(
        inputs.network.chain_id,
        &inputs.network.name,
        inputs.network.epoch_seconds,
        &inputs.ceremony_nonce,
    )
    .unwrap();
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: inputs.network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(ceremony),
    };
    let desk = Desk {
        inputs: inputs.clone(),
        scope,
        plain: plain_rules(),
    };
    // The pool's key is fixed: the tests that need a key sorting after it ([`sorting_after`]) then
    // find the same one on every run.
    let (pool, members) = (seeded(0x50, 0x50), [fresh(), fresh(), fresh()]);
    let keys = members.each_ref().map(public_key_of);
    inputs.pool_conversions = vec![desk.signed(&pool, 1, 0, |b| {
        b.multisig_register(2, &keys).expect("a conversion")
    })];
    // The pool names itself with two of its members' signatures; no key is carried.
    let builder = Builder::new(address_of(&pool), 2, Amount::ZERO, &desk.scope, &desk.plain);
    let unsigned = builder.name_register("treasury").expect("a name");
    let by_two = builder
        .sign(
            &unsigned,
            &[
                MemberKey {
                    member: 0,
                    secret: &members[0],
                },
                MemberKey {
                    member: 2,
                    secret: &members[2],
                },
            ],
        )
        .expect("signed by members");
    let (named, plain) = (fresh(), fresh());
    inputs.names = vec![
        SignedTransaction(by_two.bytes().to_vec()),
        desk.name(&named, 1, 0, "validatorone"),
    ];
    inputs.validator_requests = vec![
        desk.registration(&named, 2, None, &fresh(), &fresh()),
        desk.registration(&plain, 1, Some("validatortwo"), &fresh(), &fresh()),
    ];
    let lines = vec![
        DistributionLine {
            recipient: *address_of(&pool).as_bytes(),
            amount: 60_000_000 * ONE_ROOT,
        },
        DistributionLine {
            recipient: *address_of(&plain).as_bytes(),
            amount: 40_000_000 * ONE_ROOT,
        },
    ];
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines,
    });
    Whole {
        inputs,
        members,
        pool,
        desk,
    }
}

#[test]
fn a_genesis_of_all_four_groups_builds_and_verifies() {
    let whole = whole();
    let output = build(&whole.inputs).expect("builds");
    verify(&output, &whole.inputs).expect("verifies");
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).unwrap();
    let rules = TxRules::default().for_genesis();
    let kinds: Vec<&str> = block
        .transactions
        .iter()
        .map(|bytes| Tx::decode(bytes, &rules).unwrap().type_name())
        .collect();
    assert_eq!(
        kinds,
        [
            "GENESIS_ISSUE",
            "MULTISIG_REGISTER",
            "NAME_REGISTER",
            "NAME_REGISTER",
            "VALIDATOR_REGISTER",
            "VALIDATOR_REGISTER"
        ]
    );
    assert_eq!(build(&whole.inputs).unwrap(), output, "reproducible");
}

#[test]
fn a_multisig_account_needs_its_threshold_of_members() {
    let mut whole = whole();
    // One member of two is not enough; its signature is a valid one.
    let builder = Builder::new(
        address_of(&whole.pool),
        2,
        Amount::ZERO,
        &whole.desk.scope,
        &whole.desk.plain,
    );
    let unsigned = builder.name_register("treasury").unwrap();
    let alone = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 1,
                secret: &whole.members[1],
            }],
        )
        .unwrap();
    whole.inputs.names[0] = SignedTransaction(alone.bytes().to_vec());
    assert_eq!(code(&whole.inputs), "witness_members");
}

// ---- a key that a conversion replaced is free again (operations.md, section 6) ---------------------

#[test]
fn a_key_converted_away_may_be_a_consensus_key_a_node_key_or_a_member() {
    // The conversion removes the account's key from the key index, so a later request may name it.
    let whole = whole();
    let mut inputs = whole.inputs.clone();
    let plain = fresh();
    // The pool's key as the consensus key of a validator, and as its node key.
    inputs.validator_requests[1] =
        whole
            .desk
            .registration(&plain, 1, Some("validatortwo"), &whole.pool, &fresh());
    let output = build(&inputs).expect("the consensus key is free");
    verify(&output, &inputs).expect("it verifies");
    inputs.validator_requests[1] =
        whole
            .desk
            .registration(&plain, 1, Some("validatortwo"), &fresh(), &whole.pool);
    build(&inputs).expect("the node key is free");
    // As a member of an account converted after it: the later sender sorts after the pool's.
    let mut later = fresh();
    while address_of(&later) <= address_of(&whole.pool) {
        later = fresh();
    }
    let members = [
        public_key_of(&whole.pool),
        public_key_of(&fresh()),
        public_key_of(&fresh()),
    ];
    let mut inputs = whole.inputs.clone();
    inputs
        .pool_conversions
        .push(whole.desk.signed(&later, 1, 0, |b| {
            b.multisig_register(2, &members).expect("a conversion")
        }));
    build(&inputs).expect("the member is free");
}

#[test]
fn a_key_that_is_still_an_account_key_or_a_member_stays_in_use() {
    // The rows that the conversion does not touch: a key of an account that has not converted, and a
    // key that a conversion named as a member.
    let whole = whole();
    let holder = fresh();
    let mut inputs = whole.inputs.clone();
    inputs.names.push(whole.desk.name(&holder, 1, 0, "teamone"));
    inputs.validator_requests[1] =
        whole
            .desk
            .registration(&fresh(), 1, Some("validatortwo"), &holder, &fresh());
    assert_eq!(code(&inputs), "key_in_use", "an account key that is held");
    let mut inputs = whole.inputs.clone();
    inputs.validator_requests[1] = whole.desk.registration(
        &fresh(),
        1,
        Some("validatortwo"),
        &whole.members[0],
        &fresh(),
    );
    assert_eq!(
        code(&inputs),
        "key_in_use",
        "a consensus key that is a member"
    );
}

// ---- a key that was converted away and is named again (operations.md, section 6) ---------------------

/// The secret key of the seed of 32 bytes `fill` with `first` as its first byte.
fn seeded(first: u8, fill: u8) -> AnySecretKey {
    let mut seed = [fill; 32];
    seed[0] = first;
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(zeroize::Zeroizing::new(seed)))
}

/// A secret key whose address sorts after `first`'s: its conversion follows the first one's. The
/// keys come from fixed seeds counted upward, so the choice is the same on every run and the search
/// is bounded. The search can only fail when `first` sorts after all sixty-four of them, which a
/// random key does once in sixty-five runs: `first` is therefore a fixed key too (the pool of
/// [`whole`]), and the answer is the same on every run.
fn sorting_after(first: &AnySecretKey) -> AnySecretKey {
    (1u8..=64)
        .map(|byte| seeded(byte, 0x7a))
        .find(|key| address_of(key) > address_of(first))
        .expect("one of sixty-four fixed seeds sorts after the key")
}

#[test]
fn a_key_converted_away_and_named_again_as_a_member_stays_in_use_as_a_validator_key() {
    // The pool converts; a later account names the pool's old key as a member (allowed, the key is
    // free). From then on the member row holds the key: a consensus key or a node key of the same
    // key is `key_in_use`.
    let whole = whole();
    let later = sorting_after(&whole.pool);
    let members = [
        public_key_of(&whole.pool),
        public_key_of(&fresh()),
        public_key_of(&fresh()),
    ];
    let mut inputs = whole.inputs.clone();
    inputs
        .pool_conversions
        .push(whole.desk.signed(&later, 1, 0, |b| {
            b.multisig_register(2, &members).expect("a conversion")
        }));
    let output = build(&inputs).expect("the member is free");
    verify(&output, &inputs).expect("it verifies");
    let plain = fresh();
    let mut as_consensus = inputs.clone();
    as_consensus.validator_requests[1] =
        whole
            .desk
            .registration(&plain, 1, Some("validatortwo"), &whole.pool, &fresh());
    assert_eq!(code(&as_consensus), "key_in_use", "as a consensus key");
    let mut as_node = inputs.clone();
    as_node.validator_requests[1] =
        whole
            .desk
            .registration(&plain, 1, Some("validatortwo"), &fresh(), &whole.pool);
    assert_eq!(code(&as_node), "key_in_use", "as a node key");
}

#[test]
fn two_accounts_naming_each_others_keys_convert_and_their_keys_stay_in_use() {
    // A names B's key before B has been introduced, and B then converts naming A's old key: both
    // are accepted (B's key meets only a member row, which does not hold a first-use key). Each
    // key is then a member of the other account and stays in use as a validator key.
    let whole = whole();
    let later = sorting_after(&whole.pool);
    let mut inputs = whole.inputs.clone();
    // The pool's own members 0 and 2 sign its name; member 1 is replaced by B's key.
    let first = [
        public_key_of(&whole.members[0]),
        public_key_of(&later),
        public_key_of(&whole.members[2]),
    ];
    inputs.pool_conversions[0] = whole.desk.signed(&whole.pool, 1, 0, |b| {
        b.multisig_register(2, &first).expect("a conversion")
    });
    let second = [
        public_key_of(&whole.pool),
        public_key_of(&fresh()),
        public_key_of(&fresh()),
    ];
    inputs
        .pool_conversions
        .push(whole.desk.signed(&later, 1, 0, |b| {
            b.multisig_register(2, &second).expect("a conversion")
        }));
    let output = build(&inputs).expect("the mutual conversions build");
    verify(&output, &inputs).expect("they verify");
    assert_eq!(build(&inputs).unwrap(), output, "reproducible");
    let plain = fresh();
    for (held, label) in [(&whole.pool, "A's old key"), (&later, "B's old key")] {
        let mut as_consensus = inputs.clone();
        as_consensus.validator_requests[1] =
            whole
                .desk
                .registration(&plain, 1, Some("validatortwo"), held, &fresh());
        assert_eq!(
            code(&as_consensus),
            "key_in_use",
            "{label} as a consensus key"
        );
        let mut as_node = inputs.clone();
        as_node.validator_requests[1] =
            whole
                .desk
                .registration(&plain, 1, Some("validatortwo"), &fresh(), held);
        assert_eq!(code(&as_node), "key_in_use", "{label} as a node key");
    }
}
