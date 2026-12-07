//! Signing, assembling and checking transactions with real keys: the paths a wallet and a node take
//! for valid transactions. The cases with an altered or foreign signature are kept for a separate
//! security run and are not written here.

mod common;

use heartwood_crypto::transactions::codec::{Transaction, TxRules, UnsignedTransaction};
use heartwood_crypto::transactions::{
    Authentication, MemberKey, Memo, address_of_key, public_key_of, sign_entry, sign_transaction,
};
use heartwood_primitives::mldsa::{CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext};

use common::TestOp;

type Tx = Transaction<TestOp>;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: heartwood_primitives::mldsa::AfterAccept,
};

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap())
}

fn transfer(sender: [u8; 32], nonce: u64, memo: &str) -> UnsignedTransaction<TestOp> {
    let mut body = vec![0u8; 32];
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&1_000_000_000_000_000_000u128.to_le_bytes());
    body.extend_from_slice(&[7u8; 32]);
    UnsignedTransaction {
        nonce,
        sender,
        fee: 316 * 31_250_000_000_000,
        memo: Memo::new(memo).unwrap(),
        operation: TestOp {
            group: 1,
            ty: 6,
            name: "TRANSFER",
            body,
            signatures: 0,
        },
    }
}

fn scope(context: [u8; 32]) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: context,
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn chain() -> SigningScope {
    scope([0x5c; 32])
}

#[test]
fn a_first_transaction_carries_the_key_and_verifies() {
    selftest::run().unwrap();
    let key = secret();
    let sender = address_of_key(&public_key_of(&key));
    let unsigned = transfer(sender, 1, "first");
    let rules = TxRules::default();
    let tx = sign_transaction(
        &unsigned,
        &[MemberKey {
            member: 0,
            secret: &key,
        }],
        &chain(),
        &rules,
    )
    .unwrap();
    assert_eq!(tx.witnesses().len(), 1);
    assert_eq!(tx.carried_key(), Some(&public_key_of(&key)));
    // U is 146 bytes plus the 5-byte memo, W is 5,268
    assert_eq!(tx.len(), 146 + 5 + 5268);
    let record = Authentication::from_carried_key(&tx).unwrap();
    tx.verify_witness(&record, &chain(), &POLICY).unwrap();
    // the bytes decode to the same transaction, and the id is that of the unsigned bytes
    let again = Tx::decode(tx.bytes(), &rules).unwrap();
    assert_eq!(again, tx);
    assert_eq!(unsigned.id().unwrap(), tx.id());
    assert_eq!(unsigned.to_bytes().unwrap(), tx.unsigned_bytes());
}

#[test]
fn a_later_transaction_carries_no_key_and_the_id_ignores_the_signature() {
    selftest::run().unwrap();
    let key = secret();
    let public = public_key_of(&key);
    let unsigned = transfer(address_of_key(&public), 2, "");
    let rules = TxRules::default();
    let signed = |k: &AnySecretKey| {
        sign_transaction(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: k,
            }],
            &chain(),
            &rules,
        )
        .unwrap()
    };
    let (a, b) = (signed(&key), signed(&key));
    assert!(a.carried_key().is_none());
    assert_eq!(a.witness_bytes().len(), 3316);
    assert_eq!(a.len(), 146 + 3316);
    assert_eq!(a.id(), b.id(), "hedged signatures differ, the id does not");
    assert_ne!(a.witness_bytes(), b.witness_bytes());
    a.verify_witness(&Authentication::Key(public), &chain(), &POLICY)
        .unwrap();
}

#[test]
fn an_account_with_a_second_key_signs_with_both_in_any_order() {
    selftest::run().unwrap();
    let (account, second) = (secret(), secret());
    let unsigned = transfer(address_of_key(&public_key_of(&account)), 5, "two keys");
    let rules = TxRules::default();
    let id = unsigned.id().unwrap();
    // the second key signs first; attach puts the entries in member order
    let w1 = sign_entry(&id, 1, &second, false, &chain()).unwrap();
    let w0 = sign_entry(&id, 0, &account, false, &chain()).unwrap();
    let tx = Tx::from_parts(&unsigned, std::slice::from_ref(&w0), &rules).unwrap();
    let tx = tx.attach(w1, &rules).unwrap();
    assert_eq!(
        tx.witnesses().iter().map(|w| w.member).collect::<Vec<_>>(),
        [0, 1]
    );
    assert_eq!(tx.witness_bytes().len(), 6631);
    let record = Authentication::KeyAndSecond {
        account: public_key_of(&account),
        second: public_key_of(&second),
    };
    tx.verify_witness(&record, &chain(), &POLICY).unwrap();
}

#[test]
fn a_multisig_account_needs_its_threshold_of_members() {
    selftest::run().unwrap();
    let keys: Vec<AnySecretKey> = (0..3).map(|_| secret()).collect();
    let unsigned = transfer([9u8; 32], 7, "");
    let rules = TxRules::default();
    let signers = [
        MemberKey {
            member: 0,
            secret: &keys[0],
        },
        MemberKey {
            member: 2,
            secret: &keys[2],
        },
    ];
    let tx = sign_transaction(&unsigned, &signers, &chain(), &rules).unwrap();
    let record = Authentication::Multisig {
        threshold: 2,
        members: keys.iter().map(public_key_of).collect(),
    };
    tx.verify_witness(&record, &chain(), &POLICY).unwrap();
    assert_eq!(tx.witness_bytes().len(), 1 + 2 * 3315);
}

#[test]
fn the_same_transaction_has_one_signing_message_per_context() {
    let key = secret();
    let unsigned = transfer(address_of_key(&public_key_of(&key)), 2, "");
    let tx = sign_transaction(
        &unsigned,
        &[MemberKey {
            member: 0,
            secret: &key,
        }],
        &chain(),
        &TxRules::default(),
    )
    .unwrap();
    let genesis_context = scope([0x73; 32]);
    let a = tx.signing_message(&chain());
    let b = tx.signing_message(&genesis_context);
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_eq!(a.as_bytes().len(), 93);
    assert_eq!(
        unsigned.signing_message(&chain()).unwrap().as_bytes(),
        a.as_bytes()
    );
}

#[test]
fn the_members_present_must_be_the_members_the_record_requires() {
    use heartwood_crypto::transactions::VerifyError;
    selftest::run().unwrap();
    let keys: Vec<AnySecretKey> = (0..3).map(|_| secret()).collect();
    let publics: Vec<_> = keys.iter().map(public_key_of).collect();
    let rules = TxRules::default();
    let unsigned = transfer([9u8; 32], 7, "");
    let by = |members: &[usize]| {
        let signers: Vec<MemberKey<'_>> = members
            .iter()
            .map(|&m| MemberKey {
                member: m as u8,
                secret: &keys[m],
            })
            .collect();
        sign_transaction(&unsigned, &signers, &chain(), &rules).unwrap()
    };
    let check = |tx: &Tx, record: &Authentication| {
        tx.verify_witness(record, &chain(), &POLICY)
            .err()
            .map(|e| e.code())
    };
    let wrong = Some(Some("witness_members"));
    let one_key = Authentication::Key(publics[0].clone());
    let two_keys = Authentication::KeyAndSecond {
        account: publics[0].clone(),
        second: publics[1].clone(),
    };
    let two_of_three = Authentication::Multisig {
        threshold: 2,
        members: publics.clone(),
    };
    // a single key needs member 0 and nothing else
    assert_eq!(check(&by(&[0]), &one_key), None);
    assert_eq!(check(&by(&[0, 1]), &one_key), wrong);
    assert_eq!(check(&by(&[1]), &one_key), wrong);
    // an account with a second key needs both
    assert_eq!(check(&by(&[0]), &two_keys), wrong);
    assert_eq!(check(&by(&[0, 2]), &two_keys), wrong);
    assert_eq!(check(&by(&[0, 1]), &two_keys), None);
    // a multisig account needs its threshold, and only members it has
    assert_eq!(check(&by(&[1]), &two_of_three), wrong);
    assert_eq!(check(&by(&[1, 2]), &two_of_three), None);
    assert_eq!(check(&by(&[0, 1, 2]), &two_of_three), None);
    let two_members = Authentication::Multisig {
        threshold: 2,
        members: publics[..2].to_vec(),
    };
    assert_eq!(check(&by(&[0, 2]), &two_members), wrong);
    assert!(matches!(
        by(&[1]).verify_witness(&one_key, &chain(), &POLICY),
        Err(VerifyError::WitnessMembers)
    ));
}
