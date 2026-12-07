//! The common checks of a transaction (`operations.md`, sections 3 and 4): the witness against the
//! authentication record, the fee floor, the key roles of a carried key, the nonce, the balance and
//! the common effects. P-ID11 and the common cases of N-STATE.
//!
//! The fee floor is compared with the reference model (`tests/data/fee_floor_cases.txt`, made by
//! `gen_fee_cases.py` from `tools/idref`: the length, the signature count and the floor of random
//! transactions of every fee-bearing operation, at several allowances and base rates) and with
//! the worked fees of `fees.md`, section 5. Every transaction here is made with the builders and
//! real signatures; no signature is altered, and a transaction whose witness does not match its
//! record is not made.
//!
//! The tests that change the ledger or read the key index need the ledger's glue (`credit`,
//! `modify_account`, `add_membership`) and `KeyIndex::check_introduction`, which the integrator and
//! group ID2-E write; they are ignored until then and run with `--include-ignored`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::utils::fee_floor::{FeeError, fee_floor as raw_fee_floor};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole,
    SigningContext, SigningScope,
};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::finality::stall::Pause;
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::{
    apply_common_effects, apply_transaction, check_base, check_witness, env_of, fee_floor,
    signature_count,
};

const CASES: &str = include_str!("data/fee_floor_cases.txt");

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

const ADDON_BYTES: &str = r#"{"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
    "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
    "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000}"#;

fn milestones(allowance: u32, min_fee: u128) -> Milestones {
    let text = format!(
        r#"{{"milestones": [
        {{"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
          "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
          "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
          "dynamicFees.minFee": "{min_fee}", "dynamicFees.witnessAllowance": {{"ml-dsa-65": {allowance}}},
          "dynamicFees.addonBytes": {ADDON_BYTES}}}
    ]}}"#
    );
    Milestones::load(&text, Hrp::Tice).expect("milestones")
}

fn default_milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| milestones(3000, 31_250_000_000_000))
}

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn secrets() -> &'static [AnySecretKey] {
    static S: OnceLock<Vec<AnySecretKey>> = OnceLock::new();
    S.get_or_init(|| {
        selftest::run().expect("the verifier's self-test");
        (0..8)
            .map(|_| AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")))
            .collect()
    })
}

fn address_of(secret: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(secret))
}

fn recipient(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn ctx<'a>(params: &'a Params, scope: &'a SigningScope, height: u32) -> ApplyContext<'a> {
    ApplyContext {
        height,
        params,
        scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    }
}

/// A transfer of 10 base units of ROOT from the account of `secrets()[0]`, signed by the first
/// `signers` keys, with `nonce` and `fee`.
fn transfer(nonce: u64, fee: u128, signers: &[u8]) -> Transaction<Operation> {
    let scope = scope();
    let rules = TxRules::default();
    let builder = Builder::new(
        address_of(&secrets()[0]),
        nonce,
        Amount::new(fee),
        &scope,
        &rules,
    );
    let unsigned = builder
        .transfer(&[(recipient(9), Amount::new(10))])
        .expect("a transfer");
    sign(&builder, &unsigned, signers)
}

fn sign(
    builder: &Builder<'_>,
    unsigned: &heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    signers: &[u8],
) -> Transaction<Operation> {
    let keys: Vec<MemberKey<'_>> = signers
        .iter()
        .map(|&member| MemberKey {
            member,
            secret: secrets().get(usize::from(member)).expect("a secret"),
        })
        .collect();
    builder.sign(unsigned, &keys).expect("signed")
}

fn fund(ledger: &mut Ledger, address: Address, amount: u128) {
    ledger
        .credit(address, AssetId::ROOT, Amount::new(amount))
        .expect("credit");
}

fn set_record(ledger: &mut Ledger, address: Address, nonce: u64, record: AuthRecord) {
    ledger
        .modify_account(address, |account| {
            account.set_nonce(nonce);
            account.set_auth(record);
            Ok(())
        })
        .expect("account");
}

fn code<T>(result: Result<T, TxError>) -> Option<&'static str> {
    result.err().and_then(|error| error.code())
}

fn keys(count: usize) -> Vec<AnyPublicKey> {
    secrets().iter().take(count).map(public_key_of).collect()
}

// ---- the fee floor against the reference model and the worked fees ----------------------------

#[derive(Debug)]
struct Case {
    fields: BTreeMap<String, String>,
}

impl Case {
    fn text(&self, key: &str) -> &str {
        self.fields.get(key).map(String::as_str).expect("a field")
    }

    fn number(&self, key: &str) -> u128 {
        self.text(key).parse().expect("a number")
    }
}

fn cases() -> Vec<Case> {
    CASES
        .lines()
        .filter(|line| line.starts_with("kind="))
        .map(|line| Case {
            fields: line
                .split_whitespace()
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
        .collect()
}

/// The name of `width` letters that `gen_fee_cases.py` makes for `n`.
fn letters(n: usize, width: usize) -> String {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz";
    let at = |i: usize| char::from(*alphabet.get(i % 26).expect("a letter"));
    let mut name = String::new();
    name.push(at(n / 26));
    name.push(at(n % 26));
    for j in 0..width.saturating_sub(2) {
        name.push(at(n + j));
    }
    name
}

fn build_case(case: &Case) -> Transaction<Operation> {
    let scope = scope();
    let rules = TxRules::default();
    let nonce1 = case.number("nonce1") == 1;
    let memo = "x".repeat(usize::try_from(case.number("memo")).expect("memo"));
    let a = usize::try_from(case.number("a")).expect("a");
    let b = usize::try_from(case.number("b")).expect("b");
    let nwit = u8::try_from(case.number("nwit")).expect("nwit");
    let builder = Builder::new(
        address_of(&secrets()[0]),
        if nonce1 { 1 } else { 2 },
        Amount::new(0),
        &scope,
        &rules,
    )
    .with_memo(&memo)
    .expect("a memo");
    let proof = |role: KeyRole, index: usize| {
        builder
            .prove(role, secrets().get(index).expect("a secret"))
            .expect("a proof")
    };
    let unsigned = match case.text("kind") {
        "TRANSFER" => {
            let lines: Vec<(Address, Amount)> = (0..a)
                .map(|i| {
                    (
                        recipient(u8::try_from(i + 1).expect("small")),
                        Amount::new(1),
                    )
                })
                .collect();
            builder.transfer(&lines)
        }
        "BURN" => builder.burn(Amount::new(1)),
        "VOTE" => {
            let entries: Vec<(&str, u16)> = case
                .text("names")
                .split(',')
                .map(|entry| {
                    let (name, bp) = entry.split_once(':').expect("name:bp");
                    (name, bp.parse().expect("basis points"))
                })
                .collect();
            builder.vote(&entries)
        }
        "VALIDATOR_RESIGN" => builder.validator_resign(match a {
            0 => ResignKind::Temporary,
            1 => ResignKind::Permanent,
            _ => ResignKind::Revoke,
        }),
        "SECOND_KEY_REGISTER" => builder.second_key_register(proof(KeyRole::Second, 5)),
        "KEY_ROTATE" => builder.key_rotate(
            if a == 0 {
                RotateTarget::Account
            } else {
                RotateTarget::Second
            },
            proof(
                if a == 0 {
                    KeyRole::Account
                } else {
                    KeyRole::Second
                },
                5,
            ),
        ),
        "VALIDATOR_UPDATE" => builder.validator_update(
            if a == 2 {
                KeyRole::Consensus
            } else {
                KeyRole::Node
            },
            proof(
                if a == 2 {
                    KeyRole::Consensus
                } else {
                    KeyRole::Node
                },
                5,
            ),
        ),
        "MULTISIG_REGISTER" => {
            builder.multisig_register(u8::try_from(a).expect("threshold"), &keys(b))
        }
        "VALIDATOR_REGISTER" => {
            let name = match a {
                0 => None,
                1 => Some("a".to_string()),
                n => Some(letters(3, n)),
            };
            builder.validator_register(
                name.as_deref(),
                proof(KeyRole::Consensus, 5),
                proof(KeyRole::Node, 6),
            )
        }
        "NAME_REGISTER" => builder.name_register(&if a < 2 {
            "a".to_string()
        } else {
            letters(5, a)
        }),
        "SHARE_DECLARE" => builder.share_declare(1000, 7, recipient(9)),
        other => panic!("unknown kind {other}"),
    }
    .expect("an unsigned transaction");
    let members: Vec<u8> = (0..nwit).collect();
    sign(&builder, &unsigned, &members)
}

/// P-ID11 at small size: the length, the signature count and the floor of 240 random transactions
/// equal the reference model's, at allowances 3,000, 2,999, 1,500 and 0 and four base rates.
#[test]
fn fee_floors_equal_the_reference_model() {
    let scope = scope();
    let mut by_config: BTreeMap<(u128, u128), Milestones> = BTreeMap::new();
    let mut checked = 0;
    for case in cases() {
        let allowance = case.number("allowance");
        let min_fee = case.number("minfee");
        let loaded = by_config
            .entry((allowance, min_fee))
            .or_insert_with(|| milestones(u32::try_from(allowance).expect("allowance"), min_fee));
        let transaction = build_case(&case);
        assert_eq!(transaction.len() as u128, case.number("len"), "{case:?}");
        assert_eq!(
            signature_count(&transaction) as u128,
            case.number("w"),
            "{case:?}"
        );
        let context = ctx(loaded.at(2), &scope, 2);
        let floor = fee_floor(&context, &transaction).expect("a floor");
        assert_eq!(floor, case.number("floor"), "{case:?}");
        // Height 1 charges nothing, whatever the size.
        let genesis = ctx(loaded.at(1), &scope, 1);
        assert_eq!(fee_floor(&genesis, &transaction).expect("a floor"), 0);
        checked += 1;
    }
    assert_eq!(checked, 240);
}

/// P-ID11 at 2,000 cases: the formula alone, at the rounding edges of the size term and at the
/// extremes of `u128`; a product that does not fit is `amount_overflow` and is never wrapped.
#[test]
fn raw_fee_floors_equal_the_reference_formula() {
    let mut checked = 0;
    let mut overflows = 0;
    for line in CASES.lines().filter(|line| line.starts_with("raw ")) {
        let case = Case {
            fields: line
                .split_whitespace()
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        let got = raw_fee_floor(
            u64::try_from(case.number("len")).expect("len"),
            u64::try_from(case.number("w")).expect("w"),
            u64::try_from(case.number("allowance")).expect("allowance"),
            case.number("addon"),
            case.number("minfee"),
        );
        match case.text("floor") {
            "overflow" => {
                assert_eq!(got, Err(FeeError::AmountOverflow), "{line}");
                assert_eq!(
                    TxError::from(got.unwrap_err()).code(),
                    Some("amount_overflow")
                );
                overflows += 1;
            }
            floor => assert_eq!(got, Ok(floor.parse::<u128>().expect("a floor")), "{line}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 2000);
    assert!(overflows > 100, "the corpus must reach the overflow edge");
}

/// The sizes around the rounding edge: a memo of 0 to 255 bytes moves the length by one byte at a
/// time, so the half-byte rounding of the size term flips on every step.
#[test]
fn rounding_edge_of_the_size_term() {
    let scope = scope();
    let rules = TxRules::default();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    for memo in 0..=255usize {
        let builder = Builder::new(address_of(&secrets()[0]), 2, Amount::new(0), &scope, &rules)
            .with_memo(&"y".repeat(memo))
            .expect("a memo");
        let unsigned = builder
            .transfer(&[(recipient(1), Amount::new(1))])
            .expect("a transfer");
        let transaction = sign(&builder, &unsigned, &[0]);
        let size = transaction.len().saturating_sub(3000);
        let units = 85u128 + u128::try_from(size.div_ceil(2)).expect("small");
        assert_eq!(
            fee_floor(&context, &transaction).expect("a floor"),
            units * 31_250_000_000_000,
            "memo {memo}"
        );
    }
}

/// The worked fees of `fees.md`, section 5.
#[test]
fn worked_fees_of_the_specification() {
    let scope = scope();
    let rules = TxRules::default();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let rate = 31_250_000_000_000u128;
    let floor_of =
        |transaction: &Transaction<Operation>| fee_floor(&context, transaction).expect("a floor");
    let builder = |nonce| {
        Builder::new(
            address_of(&secrets()[0]),
            nonce,
            Amount::new(0),
            &scope,
            &rules,
        )
    };

    // TRANSFER, one recipient, key on record: 3,462 bytes, 316 units, 0.009875 ROOT.
    let b = builder(2);
    let t = sign(
        &b,
        &b.transfer(&[(recipient(1), Amount::new(1))]).expect("t"),
        &[0],
    );
    assert_eq!((t.len(), floor_of(&t)), (3462, 316 * rate));
    assert_eq!(floor_of(&t), 9_875_000_000_000_000);
    // The same as the account's first transaction: 5,414 bytes, 1,292 units.
    let b = builder(1);
    let t = sign(
        &b,
        &b.transfer(&[(recipient(1), Amount::new(1))]).expect("t"),
        &[0],
    );
    assert_eq!((t.len(), floor_of(&t)), (5414, 1292 * rate));
    // The same with a second key (two signatures): 6,777 bytes, 474 units.
    let b = builder(2);
    let t = sign(
        &b,
        &b.transfer(&[(recipient(1), Amount::new(1))]).expect("t"),
        &[0, 1],
    );
    assert_eq!((t.len(), floor_of(&t)), (6777, 474 * rate));
    // 3-of-5 multisig payment (three signatures): 10,092 bytes, 631 units.
    let t = sign(
        &b,
        &b.transfer(&[(recipient(1), Amount::new(1))]).expect("t"),
        &[0, 2, 4],
    );
    assert_eq!((t.len(), floor_of(&t)), (10092, 631 * rate));
    // NAME_REGISTER of "alice": 3,386 bytes, 4,000,193 units. SHARE_DECLARE: 3,415 bytes, 800,208.
    let t = sign(&b, &b.name_register("alice").expect("n"), &[0]);
    assert_eq!((t.len(), floor_of(&t)), (3386, 4_000_193 * rate));
    let t = sign(
        &b,
        &b.share_declare(1000, 7, recipient(1)).expect("s"),
        &[0],
    );
    assert_eq!((t.len(), floor_of(&t)), (3415, 800_208 * rate));
    // SECOND_KEY_REGISTER (two signatures counted): 8,646 bytes, 1,422 units.
    let proof = b.prove(KeyRole::Second, &secrets()[5]).expect("p");
    let t = sign(&b, &b.second_key_register(proof).expect("k"), &[0]);
    assert_eq!(
        (t.len(), signature_count(&t), floor_of(&t)),
        (8646, 2, 1422 * rate)
    );
    // VALIDATOR_UPDATE has no surcharge: 8,647 bytes, 1,324 units.
    let proof = b.prove(KeyRole::Node, &secrets()[5]).expect("p");
    let t = sign(
        &b,
        &b.validator_update(KeyRole::Node, proof).expect("u"),
        &[0],
    );
    assert_eq!((t.len(), floor_of(&t)), (8647, 1324 * rate));
    // MULTISIG_REGISTER, 2-of-3: 9,247 bytes, 3,140 units.
    let t = sign(&b, &b.multisig_register(2, &keys(3)).expect("m"), &[0]);
    assert_eq!((t.len(), floor_of(&t)), (9247, 3140 * rate));
    // BURN and VALIDATOR_RESIGN pay no floor, whatever their size.
    let t = sign(
        &b,
        &b.burn(Amount::new(20_000_000_000_000_000)).expect("b"),
        &[0, 1, 2, 3, 4],
    );
    assert_eq!(floor_of(&t), 0);
    let t = sign(
        &b,
        &b.validator_resign(ResignKind::Temporary).expect("r"),
        &[0],
    );
    assert_eq!(floor_of(&t), 0);
}

// ---- stage 2: the witness ----------------------------------------------------------------------

/// A sender with no record can send only nonce 1 (checked before any signature).
#[test]
fn keyless_sender_with_another_nonce_is_bad_nonce() {
    let scope = scope();
    let loaded = default_milestones();
    let transaction = transfer(2, 0, &[0]);
    let env = env_of(&ctx(loaded.at(2), &scope, 2), &transaction).expect("env");
    assert_eq!(code(check_witness(&env, &Ledger::new())), Some("bad_nonce"));
}

#[test]
fn keyless_account_with_a_balance_and_another_nonce_is_bad_nonce() {
    let scope = scope();
    let loaded = default_milestones();
    let transaction = transfer(3, 0, &[0]);
    let mut ledger = Ledger::new();
    fund(&mut ledger, address_of(&secrets()[0]), 1_000);
    let env = env_of(&ctx(loaded.at(2), &scope, 2), &transaction).expect("env");
    assert_eq!(code(check_witness(&env, &ledger)), Some("bad_nonce"));
}

/// A first transaction is checked against the key it carries; later ones against the record: the
/// account key, the account key and the second key (both), or a multisig threshold.
#[test]
fn witness_of_each_authentication_state_passes() {
    let scope = scope();
    let loaded = default_milestones();
    let sender = address_of(&secrets()[0]);
    let context = ctx(loaded.at(2), &scope, 2);

    let first = transfer(1, 0, &[0]);
    let env = env_of(&context, &first).expect("env");
    assert!(env.carried_key.is_some());
    check_witness(&env, &Ledger::new()).expect("a first transaction");

    let mut ledger = Ledger::new();
    set_record(
        &mut ledger,
        sender,
        1,
        AuthRecord::Key(public_key_of(&secrets()[0])),
    );
    let later = transfer(2, 0, &[0]);
    check_witness(&env_of(&context, &later).expect("env"), &ledger).expect("a key account");

    set_record(
        &mut ledger,
        sender,
        1,
        AuthRecord::KeyAndSecond {
            account: public_key_of(&secrets()[0]),
            second: public_key_of(&secrets()[1]),
        },
    );
    let both = transfer(2, 0, &[0, 1]);
    check_witness(&env_of(&context, &both).expect("env"), &ledger).expect("both keys");

    set_record(
        &mut ledger,
        sender,
        1,
        AuthRecord::Multisig {
            threshold: 2,
            members: keys(3),
        },
    );
    let two_of_three = transfer(2, 0, &[0, 2]);
    check_witness(&env_of(&context, &two_of_three).expect("env"), &ledger).expect("a multisig");
}

// ---- stage 4: the base checks ------------------------------------------------------------------

fn base_ledger(nonce: u64, balance: u128) -> Ledger {
    let mut ledger = Ledger::new();
    let sender = address_of(&secrets()[0]);
    set_record(
        &mut ledger,
        sender,
        nonce,
        AuthRecord::Key(public_key_of(&secrets()[0])),
    );
    fund(&mut ledger, sender, balance);
    ledger
}

#[test]
fn fee_is_checked_against_the_floor() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let floor = fee_floor(&context, &transfer(2, 0, &[0])).expect("floor");
    let ledger = base_ledger(1, floor * 2);
    for (fee, expect) in [
        (floor - 1, Some("fee_too_low")),
        (floor, None),
        (floor + 1, None),
        (0, Some("fee_too_low")),
    ] {
        let transaction = transfer(2, fee, &[0]);
        let env = env_of(&context, &transaction).expect("env");
        assert_eq!(
            code(check_base(&env, &ledger, Amount::new(10))),
            expect,
            "fee {fee}"
        );
    }
}

/// At height 1 the fee must be 0 and no floor applies.
#[test]
fn genesis_fee_must_be_zero() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(1), &scope, 1);
    let ledger = base_ledger(1, 1_000_000);
    for (fee, expect) in [(1, Some("genesis_fee")), (0, None)] {
        let transaction = transfer(2, fee, &[0]);
        let env = env_of(&context, &transaction).expect("env");
        assert_eq!(
            code(check_base(&env, &ledger, Amount::new(0))),
            expect,
            "fee {fee}"
        );
    }
}

/// The nonce is judged before the balance; the balance covers the fee plus what the operation
/// moves; a sum past 128 bits is `amount_overflow`.
#[test]
fn nonce_then_balance() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    // The balance is given as an offset from the fee: the transaction pays exactly its own floor
    // (a nonce-1 transaction carries the key and costs more).
    let verdict = |nonce: u64, account_nonce: u64, balance: Option<u128>, moved: u128| {
        let floor = fee_floor(&context, &transfer(nonce, 0, &[0])).expect("floor");
        let transaction = transfer(nonce, floor, &[0]);
        let env = env_of(&context, &transaction).expect("env");
        let balance = balance.map_or(0, |offset| floor + offset);
        code(check_base(
            &env,
            &base_ledger(account_nonce, balance),
            Amount::new(moved),
        ))
    };
    // A wrong nonce with too little balance is bad_nonce, below and above the current one.
    assert_eq!(verdict(5, 1, None, 10), Some("bad_nonce"));
    assert_eq!(verdict(1, 1, None, 10), Some("bad_nonce"));
    assert_eq!(verdict(3, 1, Some(10), 10), Some("bad_nonce"));
    // The right nonce: the balance must reach fee plus moved, exactly.
    assert_eq!(verdict(2, 1, Some(9), 10), Some("insufficient_balance"));
    assert_eq!(verdict(2, 1, Some(10), 10), None);
    assert_eq!(verdict(2, 1, None, 0), Some("insufficient_balance"));
    // fee + moved does not fit u128.
    assert_eq!(verdict(2, 1, Some(0), u128::MAX), Some("amount_overflow"));
}

/// The first failing check names the refusal: the key roles, then the fee, the nonce, the balance.
#[test]
fn base_checks_run_in_the_specified_order() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let first = transfer(1, 0, &[0]); // nonce 1 carries the key; fee 0 is below the floor
    let key = public_key_of(&secrets()[0]);
    let other = recipient(77);
    let verdict = |role: Option<MembershipRole>| {
        let mut ledger = Ledger::new();
        if let Some(role) = role {
            ledger
                .add_membership(
                    key.key_id(),
                    Membership {
                        role,
                        holder: other,
                    },
                )
                .expect("membership");
        }
        let env = env_of(&context, &first).expect("env");
        code(check_base(&env, &ledger, Amount::new(10)))
    };
    // Roles first: every refusal below would also apply.
    assert_eq!(
        verdict(Some(MembershipRole::Consensus)),
        Some("key_is_validator_key")
    );
    assert_eq!(
        verdict(Some(MembershipRole::Node)),
        Some("key_is_validator_key")
    );
    assert_eq!(verdict(Some(MembershipRole::Account)), Some("key_in_use"));
    assert_eq!(verdict(Some(MembershipRole::Second)), Some("key_in_use"));
    assert_eq!(verdict(Some(MembershipRole::Proven)), Some("key_in_use"));
    // A multisig member does not count against a first transaction's key: the fee comes next.
    assert_eq!(verdict(Some(MembershipRole::Member)), Some("fee_too_low"));
    assert_eq!(verdict(None), Some("fee_too_low"));
    // Fee paid: the balance (none) comes after the nonce, which is right.
    let floor = fee_floor(&context, &first).expect("floor");
    let paid = transfer(1, floor, &[0]);
    let env = env_of(&context, &paid).expect("env");
    assert_eq!(
        code(check_base(&env, &Ledger::new(), Amount::new(10))),
        Some("insufficient_balance")
    );
}

/// A burn or a resignation with a fee of 0 and nothing moved needs no balance.
#[test]
fn zero_floor_operations_pass_with_no_balance() {
    let scope = scope();
    let rules = TxRules::default();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let b = Builder::new(address_of(&secrets()[0]), 2, Amount::new(0), &scope, &rules);
    let resign = sign(
        &b,
        &b.validator_resign(ResignKind::Temporary).expect("r"),
        &[0],
    );
    let env = env_of(&context, &resign).expect("env");
    check_base(&env, &base_ledger(1, 0), Amount::ZERO).expect("a resignation");
}

// ---- the common effects ------------------------------------------------------------------------

#[test]
fn first_transaction_binds_the_key_pays_the_fee_and_sets_the_nonce() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let sender = address_of(&secrets()[0]);
    let floor = fee_floor(&context, &transfer(1, 0, &[0])).expect("floor");
    let transaction = transfer(1, floor, &[0]);
    let mut ledger = Ledger::new();
    fund(&mut ledger, sender, floor + 10);
    let env = env_of(&context, &transaction).expect("env");
    check_witness(&env, &ledger).expect("witness");
    check_base(&env, &ledger, Amount::new(10)).expect("base");
    apply_common_effects(&env, &mut ledger).expect("effects");

    let account = ledger.account(&sender).expect("the account");
    assert_eq!(account.nonce(), 1);
    assert_eq!(account.balance(AssetId::ROOT), Amount::new(10));
    assert_eq!(
        account.auth(),
        &AuthRecord::Key(public_key_of(&secrets()[0]))
    );
    let key_id = public_key_of(&secrets()[0]).key_id();
    let memberships = ledger.key_index().memberships(&key_id).expect("indexed");
    assert!(memberships.contains(&Membership {
        role: MembershipRole::Account,
        holder: sender,
    }));
    // The fee left the account; the block pays the producer and counts the burn.
    assert_eq!(
        ledger.supply().get(&AssetId::ROOT).expect("ROOT").hosted,
        Amount::new(10)
    );
}

#[test]
fn later_transaction_changes_the_nonce_and_the_balance_only() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let sender = address_of(&secrets()[0]);
    let floor = fee_floor(&context, &transfer(2, 0, &[0])).expect("floor");
    let transaction = transfer(2, floor, &[0]);
    let mut ledger = base_ledger(1, floor + 5);
    let env = env_of(&context, &transaction).expect("env");
    apply_common_effects(&env, &mut ledger).expect("effects");
    let account = ledger.account(&sender).expect("the account");
    assert_eq!(account.nonce(), 2);
    assert_eq!(account.balance(AssetId::ROOT), Amount::new(5));
    assert!(ledger.key_index().is_empty());
}

/// A fee of 0 from an account with nothing else still records the key and the nonce.
#[test]
fn zero_fee_first_transaction_creates_the_account() {
    let scope = scope();
    let rules = TxRules::default();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let b = Builder::new(address_of(&secrets()[0]), 1, Amount::new(0), &scope, &rules);
    let resign = sign(
        &b,
        &b.validator_resign(ResignKind::Temporary).expect("r"),
        &[0],
    );
    let mut ledger = Ledger::new();
    let env = env_of(&context, &resign).expect("env");
    apply_common_effects(&env, &mut ledger).expect("effects");
    let account = ledger.account(&address_of(&secrets()[0])).expect("created");
    assert_eq!(
        (account.nonce(), account.balance(AssetId::ROOT)),
        (1, Amount::ZERO)
    );
}

// ---- the staged driver -------------------------------------------------------------------------

fn vote_of_unknown_validators(nonce: u64, fee: u128) -> Transaction<Operation> {
    let scope = scope();
    let rules = TxRules::default();
    let b = Builder::new(
        address_of(&secrets()[0]),
        nonce,
        Amount::new(fee),
        &scope,
        &rules,
    );
    let names: Vec<String> = (0..20).map(|i| letters(i, 2)).collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    sign(&b, &b.vote(&entries).expect("a vote"), &[0])
}

/// The stages run in order: witness, operation, base. A keyless nonce-2 vote is `bad_nonce` (stage
/// 2) although its validators are unknown (stage 3); a nonce-1 vote for unknown validators with a
/// fee of 0 is the operation's refusal (stage 3) although the fee is below the floor (stage 4).
#[test]
fn the_driver_judges_the_stages_in_order() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let mut ledger = Ledger::new();

    let keyless = vote_of_unknown_validators(2, 0);
    assert_eq!(
        code(apply_transaction(
            &context,
            &mut ledger,
            &keyless,
            Pause::Free
        )),
        Some("bad_nonce")
    );

    let unknown = vote_of_unknown_validators(1, 0);
    assert_eq!(
        code(apply_transaction(
            &context,
            &mut ledger,
            &unknown,
            Pause::Free
        )),
        Some("unknown_validator")
    );
}

/// The genesis issuance is refused above height 1 before anything else is read (GI-1); it needs no
/// ledger to be judged.
#[test]
fn genesis_issue_above_height_one_is_genesis_only() {
    let scope = scope();
    let loaded = default_milestones();
    let rules = TxRules::default();
    let unsigned = heartwood_crypto::transactions::builders::genesis_issue(
        &[(recipient(3), Amount::new(5))],
        &rules,
    )
    .expect("an issuance");
    let transaction = heartwood_crypto::transactions::builders::assemble_genesis(&unsigned, &rules)
        .expect("assembled");
    let mut ledger = Ledger::new();
    let verdict = apply_transaction(
        &ctx(loaded.at(2), &scope, 2),
        &mut ledger,
        &transaction,
        Pause::Free,
    );
    assert_eq!(code(verdict), Some("genesis_only"));
    assert_eq!(ledger, Ledger::new());
}

/// Under the pause of the stall rule (`docs/finality.md` section 13) the first check of stage 3
/// refuses a kind that is not on the pause list (`paused`), after the witness: the keyless nonce-2
/// vote is still `bad_nonce` (stage 2), the nonce-1 vote for unknown validators is `paused` before
/// its own rule, a resignation (a kind of the list) reaches its own rule (`not_validator`), and the
/// genesis issuance above height 1 is `paused` before `genesis_only`. Nothing is changed.
#[test]
fn the_pause_is_the_first_check_of_stage_three() {
    let scope = scope();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let mut ledger = Ledger::new();
    let mut judge = |transaction: &Transaction<Operation>| {
        code(apply_transaction(
            &context,
            &mut ledger,
            transaction,
            Pause::Paused,
        ))
    };
    assert_eq!(judge(&vote_of_unknown_validators(2, 0)), Some("bad_nonce"));
    assert_eq!(judge(&vote_of_unknown_validators(1, 0)), Some("paused"));
    let rules = TxRules::default();
    let b = Builder::new(address_of(&secrets()[0]), 1, Amount::ZERO, &scope, &rules);
    let resign = sign(
        &b,
        &b.validator_resign(ResignKind::Temporary)
            .expect("a resignation"),
        &[0],
    );
    assert_eq!(judge(&resign), Some("not_validator"));
    let unsigned = heartwood_crypto::transactions::builders::genesis_issue(
        &[(recipient(3), Amount::new(5))],
        &rules,
    )
    .expect("an issuance");
    let issuance = heartwood_crypto::transactions::builders::assemble_genesis(&unsigned, &rules)
        .expect("assembled");
    assert_eq!(judge(&issuance), Some("paused"));
    assert_eq!(ledger, Ledger::new());
}

/// Every type's verdict under the pause and without it (`docs/finality.md` section 13), on the
/// same ledger: one transaction of each of the fourteen operations above the genesis block, made
/// by the builders and signed once by the sender's key (a name claim carries its holder's real
/// authorization). Under [`Pause::Paused`] each kind that is not on the pause list is refused
/// `paused` and changes nothing; a kind of the list is never refused `paused`, nor is any kind
/// under [`Pause::Free`]. Whether the list kinds then pass depends on their own rules, which are
/// not asked here.
#[test]
fn each_type_is_judged_by_the_pause_list() {
    let scope = scope();
    let rules = TxRules::default();
    let loaded = default_milestones();
    let context = ctx(loaded.at(2), &scope, 2);
    let ledger = base_ledger(1, 1_000_000_000_000_000_000);
    let b = Builder::new(
        address_of(&secrets()[0]),
        2,
        Amount::new(1_000_000_000_000_000),
        &scope,
        &rules,
    );
    let prove = |role: KeyRole, index: usize| {
        b.prove(role, secrets().get(index).expect("a secret"))
            .expect("a proof")
    };
    let names: Vec<String> = (0..20).map(|i| letters(i, 2)).collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    let holder = address_of(&secrets()[1]);
    let authorization = b
        .authorize_name_claim(
            "heldname",
            holder,
            1,
            100,
            &[MemberKey {
                member: 0,
                secret: &secrets()[1],
            }],
        )
        .expect("an authorization");
    // (the kind, whether it is on the pause list, its unsigned transaction)
    let table = [
        (
            "transfer",
            false,
            b.transfer(&[(recipient(9), Amount::new(10))]),
        ),
        ("burn", false, b.burn(Amount::new(1))),
        ("vote", false, b.vote(&entries)),
        (
            "secondKeyRegister",
            false,
            b.second_key_register(prove(KeyRole::Second, 5)),
        ),
        (
            "keyRotate",
            false,
            b.key_rotate(RotateTarget::Account, prove(KeyRole::Account, 5)),
        ),
        ("multisigRegister", false, b.multisig_register(2, &keys(3))),
        ("nameRegister", false, b.name_register("anyname")),
        (
            "nameClaim",
            false,
            b.name_claim("heldname", holder, 1, 100, authorization),
        ),
        (
            "shareDeclare",
            false,
            b.share_declare(1000, 7, recipient(9)),
        ),
        (
            "validatorRegister",
            true,
            b.validator_register(
                Some("spareone"),
                prove(KeyRole::Consensus, 5),
                prove(KeyRole::Node, 6),
            ),
        ),
        (
            "resignTemporary",
            true,
            b.validator_resign(ResignKind::Temporary),
        ),
        (
            "resignPermanent",
            true,
            b.validator_resign(ResignKind::Permanent),
        ),
        ("resignRevoke", true, b.validator_resign(ResignKind::Revoke)),
        (
            "validatorUpdate",
            true,
            b.validator_update(KeyRole::Consensus, prove(KeyRole::Consensus, 5)),
        ),
    ];
    assert_eq!(table.len(), 14);
    assert_eq!(table.iter().filter(|(_, listed, _)| *listed).count(), 5);
    for (kind, listed, unsigned) in table {
        let transaction = sign(&b, &unsigned.expect(kind), &[0]);
        for pause in [Pause::Paused, Pause::Free] {
            let mut judged = ledger.clone();
            let verdict = code(apply_transaction(
                &context,
                &mut judged,
                &transaction,
                pause,
            ));
            if pause == Pause::Paused && !listed {
                assert_eq!(verdict, Some("paused"), "{kind} under the pause");
                assert_eq!(judged, ledger, "{kind} under the pause changed the ledger");
            } else {
                assert_ne!(verdict, Some("paused"), "{kind} under {pause:?}");
            }
        }
    }
}
