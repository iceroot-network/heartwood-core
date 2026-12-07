//! The operations and the received table of real transactions, built with the production
//! builders and signed with real keys, against the rules of `api.md` section 5 and
//! `indexer.md` section 3. Every input is a legal transaction.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_indexer::effects::{
    Carried, Sign, block_credits, block_operations, carried_by, credits_of, operations_of,
};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope,
};

struct Actor {
    secret: AnySecretKey,
    address: Address,
}

fn actor() -> Actor {
    selftest::run().expect("the verifier's self-test");
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x44; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn sign(
    sender: &Actor,
    fee: u128,
    build: impl Fn(&Builder<'_>) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let (scope, rules) = (scope(), TxRules::default());
    let builder = Builder::new(sender.address, 1, Amount::new(fee), &scope, &rules);
    let unsigned = build(&builder);
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("a signed transaction")
}

#[test]
fn a_transfer_of_two_outputs_is_a_fee_and_two_pairs_and_two_received_rows() {
    let (alice, bob) = (actor(), actor());
    let outputs = [
        (bob.address, Amount::new(7)),
        (alice.address, Amount::new(3)),
    ];
    let transaction = sign(&alice, 50, |b| b.transfer(&outputs).unwrap());
    let ops = operations_of(&transaction);
    // 1 fee + 2 outputs x 2 operations, in the order api.md section 5 gives.
    assert_eq!(ops.len(), 5);
    let kinds: Vec<&str> = ops.iter().map(|op| op.kind).collect();
    assert_eq!(
        kinds,
        ["FEE", "TRANSFER", "TRANSFER", "TRANSFER", "TRANSFER"]
    );
    let change = |at: usize| ops[at].change.unwrap();
    assert_eq!((change(0).sign, change(0).amount), (Sign::Debit, 50));
    assert_eq!(ops[0].address, *alice.address.as_bytes());
    // A credit names the debit before it, and a transfer to oneself has two operations on the
    // same account.
    assert_eq!((ops[1].related, ops[2].related), (None, Some(1)));
    assert_eq!((ops[3].related, ops[4].related), (None, Some(3)));
    assert_eq!(ops[2].address, *bob.address.as_bytes());
    assert_eq!(ops[3].address, ops[4].address);
    assert_eq!(change(3).sign, Sign::Debit);
    assert_eq!(change(4).sign, Sign::Credit);
    // The credits and debits of ROOT balance but for the fee.
    let net: i128 = ops
        .iter()
        .map(|op| {
            let change = op.change.unwrap();
            let amount = i128::try_from(change.amount).unwrap();
            if change.sign == Sign::Credit {
                amount
            } else {
                -amount
            }
        })
        .sum();
    assert_eq!(net, -50);

    // The received table: a row per output, including the one to oneself.
    let rows = credits_of(4, &transaction);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].kind, rows[0].index, rows[0].amount),
        ("transfer", 4, 7)
    );
    assert_eq!(rows[0].sender, Some(*alice.address.as_bytes()));
    assert_eq!(rows[1].address, *alice.address.as_bytes());
    assert!(carried_by(4, &transaction).is_none());
}

#[test]
fn a_zero_fee_has_no_fee_operation_and_a_burn_is_one_debit() {
    let alice = actor();
    let transaction = sign(&alice, 0, |b| b.burn(Amount::new(20_000_000)).unwrap());
    let ops = operations_of(&transaction);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].kind, "BURN");
    assert_eq!(ops[0].change.unwrap().sign, Sign::Debit);
    // A burn credits no address.
    assert!(credits_of(0, &transaction).is_empty());
}

#[test]
fn an_operation_without_an_amount_is_one_operation_on_the_sender_and_votes_and_terms_are_kept() {
    let (alice, bob) = (actor(), actor());
    // A vote names 20 to 53 validators with at most 500 basis points each.
    let names: Vec<String> = ('a'..='t').map(|letter| format!("val{letter}")).collect();
    let shares: Vec<(&str, u16)> = names.iter().map(|name| (name.as_str(), 500)).collect();
    let vote = sign(&alice, 10, |b| b.vote(&shares).unwrap());
    let ops = operations_of(&vote);
    assert_eq!(ops.len(), 2);
    assert_eq!((ops[1].kind, ops[1].change), ("VOTE", None));
    assert_eq!(ops[1].address, *alice.address.as_bytes());
    let Some(Carried::Vote(row)) = carried_by(3, &vote) else {
        panic!("a vote");
    };
    assert_eq!(row.position, 3);
    assert_eq!(row.voter, *alice.address.as_bytes());
    assert_eq!(row.entries.len(), 20);
    assert_eq!(row.entries[0], ("vala".to_owned(), 500));
    assert!(row.entries.iter().all(|(_, share)| *share == 500));

    let terms = sign(&alice, 10, |b| {
        b.share_declare(2_000, 7, bob.address).unwrap()
    });
    let Some(Carried::Terms(row)) = carried_by(5, &terms) else {
        panic!("terms");
    };
    assert_eq!(
        (row.share_basis_points, row.interval_days, row.payout),
        (2_000, 7, *bob.address.as_bytes())
    );
}

#[test]
fn the_block_level_operations_are_the_donations_in_order_then_the_reward() {
    let donations = [([1; 32], 90), ([2; 32], 0), ([3; 32], 45)];
    let ops = block_operations(&donations, [9; 32], 1_710);
    let kinds: Vec<&str> = ops.iter().map(|op| op.kind).collect();
    assert_eq!(kinds, ["DONATION", "DONATION", "DONATION", "REWARD"]);
    // A zero donation is an operation (the node API lists it) and has no row of the table.
    let rows = block_credits(4, &donations, [9; 32], 1_710);
    let seen: Vec<(&str, u128, u32)> = rows.iter().map(|r| (r.kind, r.amount, r.index)).collect();
    assert_eq!(
        seen,
        [
            ("donation", 90, 4),
            ("donation", 45, 4),
            ("reward", 1_710, 4)
        ]
    );
    assert!(rows.iter().all(|row| row.sender.is_none()));
    // No payout: no reward operation.
    assert_eq!(block_operations(&[], [9; 32], 0).len(), 0);
}
