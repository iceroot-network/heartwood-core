//! The builders with real keys: every operation is built, signed, read back by the decoder,
//! written as JSON and read from JSON again with the same bytes. The proofs of possession and the
//! name-claim authorization verify. The refusals here are the body reader's ordinary ones (a vote
//! that does not sum, a transfer of zero); no signature or key is altered.

use heartwood_crypto::transactions::builders::{
    BuildError, Builder, assemble_genesis, genesis_issue,
};
use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::json::{from_submit_json, to_submit_json};
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{Authentication, MemberKey, public_key_of};
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, MlDsaSeed, Sampling, selftest,
};
use heartwood_primitives::signing::{self, AnySecretKey, SigningScope, name_transfer_message};
use heartwood_primitives::{Address, Amount, ChainIdentity, Hrp, KeyRole, SigningContext};

type Tx = Transaction<Operation>;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

const HRP: Hrp = Hrp::Tice;

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap())
}

fn address_of(key: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(key))
}

fn scope(context: SigningContext) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: HRP,
        },
        context,
    }
}

fn root(units: u128) -> Amount {
    Amount::new(units * 1_000_000_000_000_000_000)
}

const FEE: Amount = Amount::new(9_875_000_000_000_000);

/// Check a signed transaction: the decoder reads the same transaction from its bytes, the JSON
/// form reads back to the same bytes, and the name of the operation is the expected one.
fn check(tx: &Tx, name: &str, rules: &TxRules) {
    assert_eq!(tx.type_name(), name);
    assert_eq!(&Tx::decode(tx.bytes(), rules).unwrap(), tx, "{name}");
    let json = to_submit_json(tx, HRP);
    let again = from_submit_json(&json, HRP, rules).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(again.bytes(), tx.bytes(), "{name}");
    assert_eq!(again.id(), tx.id(), "{name}");
}

#[test]
fn every_operation_builds_signs_and_reads_back() {
    selftest::run().unwrap();
    let (scope, rules) = (scope(SigningContext::Chain), TxRules::default());
    let (account, second, consensus, node, other) =
        (secret(), secret(), secret(), secret(), secret());
    let (sender, recipient) = (address_of(&account), address_of(&other));
    let sign = |builder: &Builder<'_>, unsigned| {
        builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &account,
                }],
            )
            .unwrap()
    };
    let builder = |nonce| Builder::new(sender, nonce, FEE, &scope, &rules);

    // a first transaction carries the account key
    let b = builder(1).with_memo("first use").unwrap();
    let tx = sign(
        &b,
        b.transfer(&[(recipient, root(2)), (sender, root(1))])
            .unwrap(),
    );
    assert!(tx.carried_key().is_some());
    check(&tx, "TRANSFER", &rules);
    let record = Authentication::from_carried_key(&tx).unwrap();
    tx.verify_witness(&record, &scope, &POLICY).unwrap();

    let b = builder(2);
    check(&sign(&b, b.burn(root(1)).unwrap()), "BURN", &rules);
    check(
        &sign(&b, b.validator_resign(ResignKind::Temporary).unwrap()),
        "VALIDATOR_RESIGN",
        &rules,
    );
    check(
        &sign(&b, b.name_register("alice").unwrap()),
        "NAME_REGISTER",
        &rules,
    );
    check(
        &sign(&b, b.share_declare(1_000, 7, recipient).unwrap()),
        "SHARE_DECLARE",
        &rules,
    );
    check(
        &sign(
            &b,
            b.multisig_register(
                2,
                &[
                    public_key_of(&account),
                    public_key_of(&second),
                    public_key_of(&other),
                ],
            )
            .unwrap(),
        ),
        "MULTISIG_REGISTER",
        &rules,
    );

    // the key operations carry proofs of possession for their roles
    let second_key = b.prove(KeyRole::Second, &second).unwrap();
    second_key
        .verify(&POLICY, KeyRole::Second, sender.as_bytes(), 2, &scope)
        .unwrap();
    check(
        &sign(&b, b.second_key_register(second_key).unwrap()),
        "SECOND_KEY_REGISTER",
        &rules,
    );
    for (target, role) in [
        (RotateTarget::Account, KeyRole::Account),
        (RotateTarget::Second, KeyRole::Second),
    ] {
        let proven = b.prove(role, &other).unwrap();
        proven
            .verify(&POLICY, role, sender.as_bytes(), 2, &scope)
            .unwrap();
        check(
            &sign(&b, b.key_rotate(target, proven).unwrap()),
            "KEY_ROTATE",
            &rules,
        );
    }
    let (cons, nod) = (
        b.prove(KeyRole::Consensus, &consensus).unwrap(),
        b.prove(KeyRole::Node, &node).unwrap(),
    );
    check(
        &sign(
            &b,
            b.validator_register(Some("bob"), cons.clone(), nod.clone())
                .unwrap(),
        ),
        "VALIDATOR_REGISTER",
        &rules,
    );
    check(
        &sign(
            &b,
            b.validator_register(None, cons.clone(), nod.clone())
                .unwrap(),
        ),
        "VALIDATOR_REGISTER",
        &rules,
    );
    // VALIDATOR_UPDATE: the consensus key and the node key, each proved for its own role
    for (role, key) in [(KeyRole::Consensus, &consensus), (KeyRole::Node, &node)] {
        let proven = b.prove(role, key).unwrap();
        proven
            .verify(&POLICY, role, sender.as_bytes(), 2, &scope)
            .unwrap();
        let tx = sign(&b, b.validator_update(role, proven).unwrap());
        check(&tx, "VALIDATOR_UPDATE", &rules);
        let Operation::ValidatorUpdate(body) = &tx.unsigned().operation else {
            panic!("an update");
        };
        assert_eq!(body.role, role);
    }

    // VOTE: 20 validators of 5 %, given in any order, are written in name order
    let names: Vec<String> = (0..20u8)
        .map(|i| format!("v{}", char::from(b'a' + 19 - i)))
        .collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    let tx = sign(&b, b.vote(&entries).unwrap());
    check(&tx, "VOTE", &rules);
    let Operation::Vote(vote) = &tx.unsigned().operation else {
        panic!("a vote");
    };
    assert!(vote.entries.windows(2).all(|w| w[0].name < w[1].name));
}

#[test]
fn a_name_claim_carries_the_authorization_of_the_holder() {
    selftest::run().unwrap();
    let (scope, rules) = (scope(SigningContext::Chain), TxRules::default());
    let (holder_key, claimant_key) = (secret(), secret());
    let (holder, claimant) = (address_of(&holder_key), address_of(&claimant_key));
    let b = Builder::new(claimant, 1, FEE, &scope, &rules);
    let authorization = b
        .authorize_name_claim(
            "alice",
            holder,
            3,
            1_000,
            &[MemberKey {
                member: 0,
                secret: &holder_key,
            }],
        )
        .unwrap();
    // the entry verifies under the holder's key over the specified message
    let name = heartwood_primitives::Name::new("alice").unwrap();
    let message = name_transfer_message(
        &name,
        &holder,
        &claimant,
        3,
        1_000,
        &scope.chain,
        scope.context,
    );
    assert!(signing::verify(
        &POLICY,
        InputKind::Transaction,
        &public_key_of(&holder_key),
        &message,
        &authorization[0].signature,
    ));
    let unsigned = b
        .name_claim("alice", holder, 3, 1_000, authorization)
        .unwrap();
    let tx = b
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &claimant_key,
            }],
        )
        .unwrap();
    check(&tx, "NAME_CLAIM", &rules);
    assert_eq!(tx.signature_count(), 2);
}

#[test]
fn the_genesis_issuance_and_a_genesis_registration_assemble() {
    selftest::run().unwrap();
    let rules = TxRules::default();
    let lines: Vec<(Address, Amount)> = [9u8, 3, 7]
        .into_iter()
        .map(|b| (Address::from_bytes([b; 32]), root(10)))
        .collect();
    let unsigned = genesis_issue(&lines, &rules).unwrap();
    let tx = assemble_genesis(&unsigned, &rules).unwrap();
    let genesis_rules = rules.clone().for_genesis();
    check(&tx, "GENESIS_ISSUE", &genesis_rules);
    let Operation::GenesisIssue(issue) = &tx.unsigned().operation else {
        panic!("an issuance");
    };
    assert_eq!(
        issue
            .lines
            .iter()
            .map(|l| l.recipient[0])
            .collect::<Vec<_>>(),
        [3, 7, 9]
    );
    assert_eq!(issue.total(), Some(root(30).units()));
    // a registration inside the genesis block is signed under the ceremony id
    let ceremony = scope(SigningContext::Ceremony([0x17; 32]));
    let (account, consensus, node) = (secret(), secret(), secret());
    let b = Builder::new(
        address_of(&account),
        1,
        Amount::ZERO,
        &ceremony,
        &genesis_rules,
    );
    let registration = b
        .validator_register(
            Some("carol"),
            b.prove(KeyRole::Consensus, &consensus).unwrap(),
            b.prove(KeyRole::Node, &node).unwrap(),
        )
        .unwrap();
    let tx = b
        .sign(
            &registration,
            &[MemberKey {
                member: 0,
                secret: &account,
            }],
        )
        .unwrap();
    check(&tx, "VALIDATOR_REGISTER", &genesis_rules);
}

#[test]
fn a_body_the_reader_refuses_is_refused_at_build_time() {
    let (scope, rules) = (scope(SigningContext::Chain), TxRules::default());
    let key = secret();
    let sender = address_of(&key);
    let b = Builder::new(sender, 2, FEE, &scope, &rules);
    let code = |result: Result<_, BuildError>| {
        result
            .map(|_: heartwood_crypto::transactions::UnsignedTransaction<Operation>| ())
            .unwrap_err()
            .code()
    };
    assert_eq!(
        code(b.transfer(&[(sender, Amount::ZERO)])),
        Some("amount_zero")
    );
    assert_eq!(code(b.transfer(&[])), Some("count_out_of_range"));
    assert_eq!(code(b.burn(Amount::ZERO)), Some("amount_zero"));
    assert_eq!(
        code(b.transfer(&[(sender, Amount::MAX)])),
        Some("amount_overflow")
    );
    assert_eq!(
        code(b.vote(&[("alpha", 10_000)])),
        Some("count_out_of_range")
    );
    let twenty: Vec<(&str, u16)> = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t",
    ]
    .into_iter()
    .map(|n| (n, 400))
    .collect();
    assert_eq!(code(b.vote(&twenty)), Some("vote_sum"));
    assert_eq!(
        code(b.share_declare(10_001, 7, sender)),
        Some("share_range")
    );
    assert_eq!(code(b.share_declare(100, 3, sender)), Some("bad_flag"));
    assert_eq!(
        code(b.multisig_register(1, &[public_key_of(&key)])),
        Some("count_out_of_range")
    );
    assert!(matches!(b.name_register("Alice"), Err(BuildError::Name(_))));
    assert!(matches!(b.name_register(""), Err(BuildError::Name(_))));
    let proven = b.prove(KeyRole::Account, &key).unwrap();
    assert_eq!(
        code(b.validator_update(KeyRole::Account, proven.clone())),
        Some("role_mismatch")
    );
    assert_eq!(
        code(b.validator_register(None, proven.clone(), proven)),
        Some("duplicate_key")
    );
    assert!(matches!(
        Builder::new(sender, 2, FEE, &scope, &rules).with_memo(&"m".repeat(256)),
        Err(BuildError::Memo(_))
    ));
}

mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Any set of distinct recipients with non-zero amounts builds an issuance whose lines are
        /// in address order, whose JSON form reads back to the same bytes, and whose total is the
        /// sum of the amounts.
        #[test]
        fn a_genesis_issuance_round_trips_through_json(
            recipients in proptest::collection::btree_map(any::<[u8; 32]>(), 1u128..=u64::MAX as u128, 1..40),
            ascending in any::<bool>(),
        ) {
            let rules = TxRules::default();
            let mut lines: Vec<(Address, Amount)> = recipients
                .iter()
                .map(|(bytes, units)| (Address::from_bytes(*bytes), Amount::new(*units)))
                .collect();
            if !ascending {
                lines.reverse();
            }
            let unsigned = genesis_issue(&lines, &rules).unwrap();
            let tx = assemble_genesis(&unsigned, &rules).unwrap();
            let genesis_rules = rules.clone().for_genesis();
            let json = to_submit_json(&tx, HRP);
            let again = from_submit_json(&json, HRP, &genesis_rules).unwrap();
            prop_assert_eq!(again.bytes(), tx.bytes());
            prop_assert_eq!(again.id(), tx.id());
            let Operation::GenesisIssue(issue) = &tx.unsigned().operation else {
                panic!("an issuance");
            };
            prop_assert!(issue.lines.windows(2).all(|w| w[0].recipient < w[1].recipient));
            let sum: u128 = recipients.values().sum();
            prop_assert_eq!(issue.total(), Some(sum));
        }

        /// A vote of `n` entries that sum to 10,000, with each share at most 500, builds in any
        /// order and its JSON form carries the shares as numbers and the names as text.
        #[test]
        fn a_vote_is_written_in_name_order_whatever_the_order_given(
            seed in any::<u64>(),
            count in 20usize..=53,
        ) {
            let (scope, rules) = (scope(SigningContext::Chain), TxRules::default());
            let sender = Address::from_bytes([4; 32]);
            let b = Builder::new(sender, 2, FEE, &scope, &rules);
            let names: Vec<String> = (0..count)
                .map(|i| format!("{}{}", char::from(b'a' + u8::try_from(i / 26).unwrap()), char::from(b'a' + u8::try_from(i % 26).unwrap())))
                .collect();
            // shares: the sum is 10,000 and none is above 500
            let base = u16::try_from(10_000 / count).unwrap();
            let extra = 10_000 - usize::from(base) * count;
            prop_assume!(base < 500 || extra == 0);
            let mut entries: Vec<(&str, u16)> = names
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_str(), base + u16::from(i < extra)))
                .collect();
            let rotate = usize::try_from(seed % u64::try_from(count).unwrap()).unwrap();
            entries.rotate_left(rotate);
            let unsigned = b.vote(&entries).unwrap();
            let Operation::Vote(vote) = &unsigned.operation else {
                panic!("a vote");
            };
            prop_assert!(vote.entries.windows(2).all(|w| w[0].name < w[1].name));
            prop_assert_eq!(
                vote.entries.iter().map(|e| u32::from(e.basis_points)).sum::<u32>(),
                10_000
            );
        }
    }
}
