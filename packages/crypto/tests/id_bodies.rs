//! The operation bodies against the specification vectors (`vectors/id`): the positive records of
//! classes I02 (transaction encoding), I03 (proof-of-possession messages) and I07 (name syntax).
//!
//! Until the vector runner of the formats exists, this file is the stand-in: it reads the records
//! that hold a transaction or a body and checks that
//!
//! - the body of every `tx_decode` record reads into the operation the record's fields describe,
//!   and writes back to the same bytes;
//! - the body of every `tx_encode` record, built from the record's fields, equals the bytes of the
//!   record's unsigned transaction;
//! - the type pair, the type name and the signature count agree with the record;
//! - the proof-of-possession digest and message equal those of every `pop_signing_message`
//!   record, and every proof in a decoded transaction that such a record covers verifies for its
//!   role, account and nonce;
//! - the name syntax answers every `name_syntax` record.
//!
//! The refusal records of a body whose transaction is complete and carries valid signatures for the
//! bytes it has (a value out of range, a role or a flag that no rule allows) are run too, as
//! ordinary refusals (`RUN_VALUE_LEVEL_REFUSALS`). Records whose bytes are cut, appended to or
//! patched into invalid text are not read.

use std::path::PathBuf;

use heartwood_crypto::transactions::registry::{OperationKind, TypeClass, classify};
use heartwood_crypto::transactions::types::{
    AuthorizationEntry, BodyLimits, Burn, GenesisIssue, IssueLine, KeyRotation,
    MultisigRegistration, NameClaim, Operation, ProvenKey, ResignKind, RotateTarget, SecondKey,
    ShareTerms, Transfer, TransferLine, ValidatorKeyUpdate, ValidatorRegistration, Vote, VoteEntry,
    proof_digest,
};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_crypto::validation::names::check_syntax;
use heartwood_primitives::mldsa::{self, AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::signing::{SigningScope, SigningTag};
use heartwood_primitives::{
    AnyPublicKey, AnySignature, ChainIdentity, Hrp, KeyRole, SchemeId, SigningContext,
};
use serde_json::Value;

fn records(class: &str) -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "id",
        &format!("{class}.jsonl"),
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record.get("meta").is_none())
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not text in {value}"))
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(value, key)).unwrap_or_else(|error| panic!("{key}: {error}"))
}

fn array32(value: &Value, key: &str) -> [u8; 32] {
    bytes(value, key)
        .try_into()
        .unwrap_or_else(|_| panic!("{key} is not 32 bytes"))
}

fn u128_of(value: &Value, key: &str) -> u128 {
    text(value, key)
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not an integer"))
}

fn number(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is not a number in {value}"))
}

fn public_key(value: &Value) -> AnyPublicKey {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(value, "public_key")).expect("a valid key")
}

fn signature(value: &Value, key: &str) -> AnySignature {
    AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(value, key))
        .expect("a signature of the right length")
}

fn proven(value: &Value) -> ProvenKey {
    ProvenKey {
        key: public_key(value),
        proof: signature(value, "proof"),
    }
}

/// The signing scope a proof record names: its chain id and its context.
fn scope_of(input: &Value) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: text(input, "chain_id").parse().expect("a chain id"),
            genesis_hash: array32(input, "context"),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn role_of(byte: u64) -> KeyRole {
    KeyRole::from_wire(u8::try_from(byte).expect("a byte")).expect("a role")
}

/// The operation a record's `fields.body` describes.
fn operation_from_json(kind: OperationKind, body: &Value) -> Operation {
    match kind {
        OperationKind::GenesisIssue => Operation::GenesisIssue(GenesisIssue {
            asset_id: array32(body, "asset_id"),
            lines: body["records"]
                .as_array()
                .expect("records")
                .iter()
                .map(|line| IssueLine {
                    recipient: array32(line, "recipient"),
                    amount: u128_of(line, "amount"),
                })
                .collect(),
        }),
        OperationKind::SecondKeyRegister => {
            Operation::SecondKeyRegister(SecondKey { key: proven(body) })
        }
        OperationKind::ValidatorRegister => {
            let keys = body["keys"].as_array().expect("keys");
            assert_eq!(keys.len(), 2);
            for (key, role) in keys.iter().zip([2u64, 3]) {
                assert_eq!(number(key, "role"), role);
            }
            let name = text(body, "name");
            Operation::ValidatorRegister(ValidatorRegistration {
                name: (!name.is_empty()).then(|| name.to_owned()),
                consensus: proven(&keys[0]),
                node: proven(&keys[1]),
            })
        }
        OperationKind::Transfer => Operation::Transfer(Transfer {
            asset_id: array32(body, "asset_id"),
            lines: body["outputs"]
                .as_array()
                .expect("outputs")
                .iter()
                .map(|line| TransferLine {
                    amount: u128_of(line, "amount"),
                    recipient: array32(line, "recipient"),
                })
                .collect(),
        }),
        OperationKind::ValidatorResign => Operation::ValidatorResign(
            ResignKind::from_wire(u8::try_from(number(body, "kind")).expect("a byte"))
                .expect("a kind"),
        ),
        OperationKind::Burn => Operation::Burn(Burn {
            asset_id: array32(body, "asset_id"),
            amount: u128_of(body, "amount"),
        }),
        OperationKind::Vote => Operation::Vote(Vote {
            entries: body["votes"]
                .as_array()
                .expect("votes")
                .iter()
                .map(|entry| VoteEntry {
                    name: text(entry, "validator").to_owned(),
                    basis_points: u16::try_from(number(entry, "basis_points")).expect("a u16"),
                })
                .collect(),
        }),
        OperationKind::KeyRotate => Operation::KeyRotate(KeyRotation {
            target: match number(body, "target") {
                0 => RotateTarget::Account,
                1 => RotateTarget::Second,
                other => panic!("target {other}"),
            },
            key: proven(body),
        }),
        OperationKind::ValidatorUpdate => Operation::ValidatorUpdate(ValidatorKeyUpdate {
            role: role_of(number(body, "role")),
            key: proven(body),
        }),
        OperationKind::MultisigRegister => Operation::MultisigRegister(MultisigRegistration {
            threshold: u8::try_from(number(body, "threshold")).expect("a byte"),
            members: body["members"]
                .as_array()
                .expect("members")
                .iter()
                .map(public_key)
                .collect(),
        }),
        OperationKind::NameRegister => Operation::NameRegister(text(body, "name").to_owned()),
        OperationKind::NameClaim => Operation::NameClaim(NameClaim {
            name: text(body, "name").to_owned(),
            holder: array32(body, "holder"),
            holder_nonce: text(body, "holder_nonce").parse().expect("a nonce"),
            expiry: u32::try_from(number(body, "expiry")).expect("a height"),
            authorization: body["authorization"]
                .as_array()
                .expect("authorization")
                .iter()
                .map(|entry| AuthorizationEntry {
                    member: u8::try_from(number(entry, "member")).expect("a byte"),
                    signature: signature(entry, "signature"),
                })
                .collect(),
        }),
        OperationKind::Evidence => panic!("no stored body of EVIDENCE: the vectors predate it"),
        OperationKind::AssetCreate
        | OperationKind::AssetMetadataUpdate
        | OperationKind::AuthorityPropose
        | OperationKind::AuthorityAccept
        | OperationKind::AuthorityCancel
        | OperationKind::AuthorityRenounce
        | OperationKind::TimeLockTransfer
        | OperationKind::TimeLockClaim
        | OperationKind::HtlcLock
        | OperationKind::HtlcClaim
        | OperationKind::HtlcRefund
        | OperationKind::Swap
        | OperationKind::AssetExit => panic!("no stored ID body of the asset group"),
        OperationKind::ShareDeclare => Operation::ShareDeclare(ShareTerms {
            share_basis_points: u16::try_from(number(body, "share_basis_points")).expect("a u16"),
            interval_days: u8::try_from(number(body, "interval_days")).expect("a byte"),
            payout: array32(body, "payout"),
        }),
    }
}

/// The fields of the header that precede a body.
struct Header {
    group: u32,
    type_id: u16,
    nonce: u64,
    sender: [u8; 32],
    fee: u128,
    body_start: usize,
}

fn header(unsigned: &[u8]) -> Header {
    let mut reader = Reader::new(unsigned);
    assert_eq!(reader.u8().expect("format"), 1);
    let group = reader.u32_le().expect("group");
    let type_id = reader.u16_le().expect("type");
    let nonce = reader.u64_le().expect("nonce");
    let sender = reader.array::<32>().expect("sender");
    let fee = u128::from_le_bytes(reader.array::<16>().expect("fee"));
    let memo_len = usize::from(reader.u8().expect("memo length"));
    reader.bytes(memo_len).expect("memo");
    Header {
        group,
        type_id,
        nonce,
        sender,
        fee,
        body_start: reader.offset(),
    }
}

fn kind_of(header: &Header) -> OperationKind {
    match classify(header.group, header.type_id) {
        TypeClass::Active(kind) => kind,
        other => panic!("{}/{} is {other:?}", header.group, header.type_id),
    }
}

fn policy() -> CrossCheckPolicy {
    CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    }
}

/// The proofs of an operation with the role each is made for.
fn proofs(op: &Operation) -> Vec<(KeyRole, &ProvenKey)> {
    match op {
        Operation::SecondKeyRegister(body) => vec![(KeyRole::Second, &body.key)],
        Operation::ValidatorRegister(body) => {
            vec![
                (KeyRole::Consensus, &body.consensus),
                (KeyRole::Node, &body.node),
            ]
        }
        Operation::KeyRotate(body) => vec![(body.target.proof_role(), &body.key)],
        Operation::ValidatorUpdate(body) => vec![(body.role, &body.key)],
        _ => Vec::new(),
    }
}

#[test]
fn i02_bodies_read_and_write_as_the_reference_does() {
    let mut decoded = 0usize;
    let mut encoded = 0usize;
    let mut kinds = std::collections::BTreeSet::new();
    for record in records("I02") {
        let op = record["op"].as_str().expect("op");
        let note = record["note"].as_str().unwrap_or_default();
        match op {
            "tx_decode" => {
                let Some(fields) = record["output"].get("fields") else {
                    continue; // a refusal of the decoder: not run
                };
                let t = bytes(&record["input"], "t");
                let header = header(&t);
                let kind = kind_of(&header);
                assert_eq!(fields["type_name"], kind.name(), "{note}");
                assert_eq!(number(fields, "type_group"), u64::from(kind.group()));
                assert_eq!(number(fields, "type"), u64::from(kind.type_id()));
                let mut reader = Reader::new(&t[header.body_start..]);
                let read = Operation::read(kind, &mut reader, header.fee, &BodyLimits::fresh())
                    .unwrap_or_else(|error| panic!("{note}: {}", error.code()));
                assert_eq!(read, operation_from_json(kind, &fields["body"]), "{note}");
                let used = reader.offset();
                assert_eq!(
                    read.to_bytes().expect("writes"),
                    t[header.body_start..header.body_start + used],
                    "{note}"
                );
                kinds.insert(kind.name());
                decoded += 1;
            }
            "tx_encode" => {
                let fields = &record["input"]["fields"];
                let u = bytes(&record["output"], "u");
                let header = header(&u);
                let kind = kind_of(&header);
                assert_eq!(fields["type_name"], kind.name(), "{note}");
                let built = operation_from_json(kind, &fields["body"]);
                assert_eq!(built.kind(), kind);
                assert_eq!(
                    built.to_bytes().expect("writes"),
                    u[header.body_start..],
                    "{note}"
                );
                let signatures =
                    usize::try_from(number(&record["output"], "signatures")).expect("a count");
                let witness_entries = fields["witness"].as_array().map_or(0, Vec::len);
                assert_eq!(
                    built.body_signature_count() + witness_entries,
                    signatures,
                    "{note}"
                );
                kinds.insert(kind.name());
                encoded += 1;
            }
            _ => {}
        }
    }
    assert_eq!(kinds.len(), 13, "every operation is covered: {kinds:?}");
    println!("I02: {decoded} tx_decode and {encoded} tx_encode body records equal");
    assert!(decoded >= 25 && encoded >= 31);
}

#[test]
fn i03_proof_digests_and_messages_equal_the_reference_and_the_proofs_verify() {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let pops: Vec<Value> = records("I03")
        .into_iter()
        .filter(|record| record["op"] == "pop_signing_message")
        .collect();
    assert!(pops.len() >= 20);
    let mut digests = 0;
    for record in &pops {
        let input = &record["input"];
        let key = public_key(input);
        let account = array32(input, "account");
        let nonce: u64 = text(input, "nonce").parse().expect("a nonce");
        let role = role_of(number(input, "role"));
        let digest = proof_digest(role, &account, nonce, &key);
        assert_eq!(hex::encode(digest), text(&record["output"], "digest"));
        let scope = scope_of(input);
        let payload = scope.message(SigningTag::Proof(role), &digest);
        assert_eq!(
            hex::encode(payload.as_bytes()),
            text(&record["output"], "message")
        );
        digests += 1;
    }
    // Proofs of the decoded transactions that a record covers verify for their role.
    let mut verified = 0;
    for record in records("I02") {
        if record["op"] != "tx_decode" || record["output"].get("fields").is_none() {
            continue;
        }
        let t = bytes(&record["input"], "t");
        let header = header(&t);
        let kind = kind_of(&header);
        let op = operation_from_json(kind, &record["output"]["fields"]["body"]);
        for (role, proven) in proofs(&op) {
            let covering = pops.iter().find(|pop| {
                let input = &pop["input"];
                array32(input, "account") == header.sender
                    && text(input, "nonce") == header.nonce.to_string()
                    && number(input, "role") == u64::from(role.wire_value())
                    && bytes(input, "public_key") == proven.key.as_bytes()
            });
            let Some(pop) = covering else { continue };
            let input = &pop["input"];
            let scope = scope_of(input);
            proven
                .verify(&policy(), role, &header.sender, header.nonce, &scope)
                .unwrap_or_else(|error| panic!("{}: {}", record["note"], error.code()));
            verified += 1;
        }
    }
    println!(
        "I03: {digests} pop_signing_message records equal; {verified} proofs of I02 transactions verify"
    );
    assert!(verified > 0);
}

#[test]
fn i07_name_syntax_answers_every_record() {
    let mut checked = 0;
    for record in records("I07") {
        if record["op"] != "name_syntax" {
            continue;
        }
        let name = bytes(&record["input"], "name");
        let verdict = check_syntax(&name);
        let output = &record["output"];
        if output.get("accepted").is_some() {
            assert_eq!(
                verdict.map(str::as_bytes),
                Ok(name.as_slice()),
                "{}",
                record["note"]
            );
        } else {
            assert_eq!(text(output, "refusal"), "bad_name");
            assert_eq!(
                verdict.map_err(|error| error.code()),
                Err("bad_name"),
                "{}",
                record["note"]
            );
        }
        checked += 1;
    }
    println!("I07: {checked} name_syntax records equal");
    assert_eq!(checked, 78);
}

/// The refusal codes a decoder gives for the header or a body; a block record that expects one of
/// them is a decoder refusal and is not read.
const STATIC_CODES: [&str; 43] = [
    "tx_too_large",
    "format_unlisted",
    "reserved_type",
    "unknown_type",
    "genesis_type_not_allowed",
    "nonce_zero",
    "nonce_zero_only",
    "sender_not_zero",
    "fee_not_zero",
    "memo_not_empty",
    "bad_utf8",
    "truncated",
    "trailing_bytes",
    "bad_scheme",
    "bad_key_length",
    "key_t1_zero",
    "bad_signature_length",
    "asset_not_accepted",
    "count_out_of_range",
    "amount_zero",
    "not_increasing",
    "role_mismatch",
    "retired_role",
    "unknown_role",
    "bad_flag",
    "bad_name",
    "threshold_range",
    "duplicate_member",
    "share_range",
    "amount_overflow",
    "vote_too_large",
    "vote_share_range",
    "vote_sum",
    "witness_count_zero",
    "witness_count_high",
    "member_out_of_range",
    "member_order",
    "key_not_allowed",
    "witness_count_unexpected",
    "key_missing",
    "key_address_mismatch",
    "bad_block_witness",
    "reserved_field_nonzero",
];

/// Every transaction of a block: the bytes of each `T`.
fn block_transactions(block: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = Reader::new(block);
    reader.bytes(5).expect("version and timestamp");
    let height = reader.u32_le().expect("height");
    let mut reader = Reader::new(block);
    reader.bytes(41).expect("up to the count");
    let count = usize::try_from(reader.u32_le().expect("count")).expect("a count");
    let witness = if height == 1 { 3 } else { 3_312 };
    let mut reader = Reader::new(block);
    reader.bytes(249 + witness).expect("header and witness");
    let lengths: Vec<usize> = (0..count)
        .map(|_| usize::try_from(reader.u32_le().expect("length")).expect("a length"))
        .collect();
    lengths
        .into_iter()
        .map(|length| reader.bytes(length).expect("a transaction").to_vec())
        .collect()
}

/// Read the body of one transaction and check that it writes back to the same bytes; false when
/// the pair is not an active type.
fn body_round_trips(t: &[u8]) -> bool {
    let header = header(t);
    let TypeClass::Active(kind) = classify(header.group, header.type_id) else {
        return false;
    };
    let mut reader = Reader::new(&t[header.body_start..]);
    let op = Operation::read(kind, &mut reader, header.fee, &BodyLimits::fresh())
        .unwrap_or_else(|error| panic!("{}: {}", kind.name(), error.code()));
    assert_eq!(op.kind(), kind);
    assert_eq!(
        op.to_bytes().expect("writes"),
        t[header.body_start..header.body_start + reader.offset()]
    );
    true
}

#[test]
fn the_bodies_in_the_blocks_of_the_vectors_read_and_write_back() {
    let root: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "vectors", "id"]
        .iter()
        .collect();
    let mut by_kind = std::collections::BTreeMap::<&str, usize>::new();
    let mut count = |t: &[u8], skipped: &mut usize| {
        if body_round_trips(t) {
            let header = header(t);
            let kind = kind_of(&header);
            *by_kind.entry(kind.name()).or_default() += 1;
        } else {
            *skipped += 1;
        }
    };
    let mut skipped = 0usize;
    let mut blocks = 0usize;
    for file in ["devnet-53", "donations", "gaps", "tour"] {
        let genesis: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("genesis").join(format!("{file}.json")))
                .expect("a genesis file"),
        )
        .expect("JSON");
        let block = bytes(&genesis, "block");
        for t in block_transactions(&block) {
            assert!(
                kind_of(&header(&t)).allowed_in_genesis(),
                "the genesis block of {file} holds a type it does not admit"
            );
            count(&t, &mut skipped);
        }
        blocks += 1;
        let chain: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("chains").join(format!("{file}.json")))
                .expect("a chain file"),
        )
        .expect("JSON");
        for block in chain["blocks"].as_array().expect("blocks") {
            let block = hex::decode(block.as_str().expect("hex")).expect("hex");
            for t in block_transactions(&block) {
                count(&t, &mut skipped);
            }
            blocks += 1;
        }
    }
    let mut records_read = 0usize;
    let mut records_not_run = 0usize;
    for class in ["I07", "I08", "I13", "I17", "I18"] {
        for record in records(class) {
            if record["op"] != "block_apply" {
                continue;
            }
            let expects_static = record["output"]["refusal"]
                .as_str()
                .is_some_and(|code| STATIC_CODES.contains(&code));
            if expects_static {
                records_not_run += 1;
                continue;
            }
            for t in block_transactions(&bytes(&record["input"], "block")) {
                count(&t, &mut skipped);
            }
            blocks += 1;
            records_read += 1;
        }
    }
    let total: usize = by_kind.values().sum();
    println!(
        "{blocks} blocks, {total} bodies read and written back, {skipped} not of an active type; {records_read} block_apply records read, {records_not_run} not run; by kind {by_kind:?}"
    );
    assert_eq!(by_kind.len(), 13, "every operation appears: {by_kind:?}");
    assert!(
        total >= 240 && records_read >= 140,
        "{total} bodies, {records_read} records"
    );
}

/// The name a transaction offers to a registration, if its operation registers one. A body that
/// does not read is a failure of the test: the records it is given hold valid bodies.
fn offered_name(t: &[u8]) -> Option<String> {
    let header = header(t);
    let TypeClass::Active(kind) = classify(header.group, header.type_id) else {
        return None;
    };
    let mut reader = Reader::new(&t[header.body_start..]);
    let op = Operation::read(kind, &mut reader, header.fee, &BodyLimits::fresh())
        .unwrap_or_else(|error| panic!("{}: {}", kind.name(), error.code()));
    match op {
        Operation::NameRegister(name) => Some(name),
        Operation::ValidatorRegister(registration) => registration.name,
        _ => None,
    }
}

#[test]
fn name_rules_agree_with_the_name_records_of_the_vectors() {
    use heartwood_crypto::validation::names::{NameRules, check_name};
    let rules = NameRules::for_version(1).expect("list version 1");
    let root: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "vectors", "id"]
        .iter()
        .collect();
    let mut genesis_names = 0;
    for file in ["devnet-53", "donations", "gaps", "tour"] {
        let genesis: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("genesis").join(format!("{file}.json")))
                .expect("a genesis file"),
        )
        .expect("JSON");
        for t in block_transactions(&bytes(&genesis, "block")) {
            if let Some(name) = offered_name(&t) {
                assert_eq!(check_name(&name, &rules, true), Ok(()), "{file}: {name}");
                genesis_names += 1;
            }
        }
    }
    let mut refused = 0;
    let mut accepted = 0;
    for class in ["I07", "I08", "I13", "I17", "I18"] {
        for record in records(class) {
            if record["op"] != "block_apply" {
                continue;
            }
            let expected = record["output"]["refusal"].as_str();
            for t in block_transactions(&bytes(&record["input"], "block")) {
                let Some(name) = offered_name(&t) else {
                    continue;
                };
                let verdict = check_name(&name, &rules, false);
                match expected {
                    Some(code @ ("name_forbidden_substring" | "name_reserved" | "name_banned")) => {
                        assert_eq!(
                            verdict.map_err(|error| error.code()),
                            Err(code),
                            "{}",
                            record["note"]
                        );
                        refused += 1;
                    }
                    _ => {
                        assert_eq!(verdict, Ok(()), "{}: {name}", record["note"]);
                        accepted += 1;
                    }
                }
            }
        }
    }
    println!(
        "names: {genesis_names} genesis names pass; {refused} refusals equal, {accepted} offered names pass in the other block records"
    );
    assert!(
        genesis_names >= 50,
        "the genesis blocks hold {genesis_names} names"
    );
    assert!(
        refused >= 15 && accepted >= 20,
        "{refused} refusals, {accepted} accepted"
    );
}

/// Whether the refusal records that hold a complete transaction with one value out of range are run.
/// Setting it to false leaves every refusal record unread.
const RUN_VALUE_LEVEL_REFUSALS: bool = true;

/// The refusal codes a body reader gives for a complete body. `truncated` and `trailing_bytes`
/// need cut or appended bytes and are not in the list; `bad_proof` is a signature verdict.
const BODY_CODES: [&str; 25] = [
    "bad_scheme",
    "bad_key_length",
    "key_t1_zero",
    "bad_signature_length",
    "asset_not_accepted",
    "count_out_of_range",
    "amount_zero",
    "not_increasing",
    "role_mismatch",
    "retired_role",
    "unknown_role",
    "bad_flag",
    "bad_name",
    "threshold_range",
    "duplicate_member",
    "share_range",
    "amount_overflow",
    "vote_too_large",
    "vote_share_range",
    "vote_sum",
    "witness_count_zero",
    "witness_count_high",
    "member_out_of_range",
    "member_order",
    "key_not_allowed",
];

#[test]
fn value_level_body_refusals_equal_the_reference() {
    if !RUN_VALUE_LEVEL_REFUSALS {
        return;
    }
    let mut run = 0usize;
    let mut left = 0usize;
    let mut by_code = std::collections::BTreeMap::<String, usize>::new();
    for class in ["I02", "I13"] {
        for record in records(class) {
            let (t, expected) = match record["op"].as_str() {
                Some("tx_decode") | Some("tx_static_refusal") => {
                    let Some(code) = record["output"]["refusal"].as_str() else {
                        continue;
                    };
                    (bytes(&record["input"], "t"), code.to_owned())
                }
                _ => continue,
            };
            if !BODY_CODES.contains(&expected.as_str()) {
                left += 1;
                continue;
            }
            let header = header(&t);
            let kind = kind_of(&header);
            let mut reader = Reader::new(&t[header.body_start..]);
            let verdict = Operation::read(kind, &mut reader, header.fee, &BodyLimits::fresh());
            assert_eq!(
                verdict.map(|_| ()).map_err(|error| error.code()),
                Err(expected.as_str()),
                "{class}: {}",
                record["note"]
            );
            *by_code.entry(expected).or_default() += 1;
            run += 1;
        }
    }
    println!(
        "{run} value-level body refusals equal, {left} records of other refusals (header, witness, cut or appended bytes) not read; by code {by_code:?}"
    );
    assert!(run >= 70, "{run} refusals");
}
