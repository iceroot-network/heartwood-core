//! The proofs of possession of `SECOND_KEY_REGISTER` and `KEY_ROTATE` (stage 5, valid proofs), and
//! the effects of the three key operations on the accounts and the key index.
//!
//! The effects tests need the ledger's glue (`credit`, `modify_account`, `add_membership`,
//! `remove_membership`, which the integrator writes after the record groups merge) and
//! `KeyIndex::check_introduction` (group ID2-E), and are ignored until then; run them with
//! `cargo test -p heartwood-transactions --test key_effects -- --include-ignored`. Every transaction
//! here is signed with the builders, so every signature and proof is valid; the judgement of the
//! signatures is another group's. A proof that does not verify is not written; those cases are kept on a separate list.

mod common;

use std::collections::BTreeSet;

use common::{Actor, BURN_MINIMUM, Chain, run};
use heartwood_crypto::transactions::types::{
    KeyRotation, MultisigRegistration, Operation, RotateTarget, SecondKey,
};
use heartwood_primitives::{Amount, AssetId, KeyRole};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_transactions::handlers::OperationRule;
use heartwood_transactions::handlers::core::second_key_registration::SecondKeyRule;
use heartwood_transactions::handlers::group2::burn::BurnRule;
use heartwood_transactions::handlers::keys::key_rotate::KeyRotateRule;
use heartwood_transactions::handlers::keys::multisig_register::MultisigRegisterRule;

fn second_key_body(operation: &Operation) -> SecondKey {
    match operation {
        Operation::SecondKeyRegister(body) => body.clone(),
        other => panic!("not a second key: {other:?}"),
    }
}

fn rotation_body(operation: &Operation) -> KeyRotation {
    match operation {
        Operation::KeyRotate(body) => body.clone(),
        other => panic!("not a rotation: {other:?}"),
    }
}

fn registration_body(operation: &Operation) -> MultisigRegistration {
    match operation {
        Operation::MultisigRegister(body) => body.clone(),
        other => panic!("not a registration: {other:?}"),
    }
}

#[test]
fn the_proof_of_a_second_key_verifies_for_role_1_at_the_senders_nonce() {
    let chain = Chain::new();
    let (alice, second) = (Actor::new(), Actor::new());
    let builder = chain.builder(alice.address, 1);
    let proven = builder.prove(KeyRole::Second, &second.secret).unwrap();
    let unsigned = builder.second_key_register(proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let env = chain.env(2, &transaction);
    let body = second_key_body(&transaction.unsigned().operation);
    // The proof rule reads no record: an empty ledger serves.
    SecondKeyRule::verify_embedded(&env, &Ledger::new(), &body).unwrap();
}

#[test]
fn the_proof_of_a_rotation_verifies_for_the_role_of_its_target() {
    let chain = Chain::new();
    let (alice, new) = (Actor::new(), Actor::new());
    for (target, role) in [
        (RotateTarget::Account, KeyRole::Account),
        (RotateTarget::Second, KeyRole::Second),
    ] {
        let builder = chain.builder(alice.address, 3);
        let proven = builder.prove(role, &new.secret).unwrap();
        let unsigned = builder.key_rotate(target, proven).unwrap();
        let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
        let env = chain.env(2, &transaction);
        let body = rotation_body(&transaction.unsigned().operation);
        KeyRotateRule::verify_embedded(&env, &Ledger::new(), &body).unwrap();
    }
}

fn memberships(ledger: &Ledger, actor: &Actor) -> BTreeSet<Membership> {
    ledger
        .key_index()
        .memberships(&actor.key.key_id())
        .cloned()
        .unwrap_or_default()
}

fn has(ledger: &Ledger, actor: &Actor, role: MembershipRole, holder: &Actor) -> bool {
    memberships(ledger, actor).contains(&Membership {
        role,
        holder: holder.address,
    })
}

fn funded(actor: &Actor) -> Ledger {
    let mut ledger = Ledger::new();
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1_000))
        .unwrap();
    ledger
        .credit(actor.address, AssetId::ROOT, Amount::new(1_000))
        .unwrap();
    ledger
}

#[test]
fn a_second_key_joins_the_record_and_the_index() {
    let chain = Chain::new();
    let (alice, second, third) = (Actor::new(), Actor::new(), Actor::new());
    let mut ledger = funded(&alice);

    // A first transaction: the carried key is the account key the rules read.
    let builder = chain.builder(alice.address, 1);
    let proven = builder.prove(KeyRole::Second, &second.secret).unwrap();
    let unsigned = builder.second_key_register(proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = second_key_body(&transaction.unsigned().operation);
    run::<SecondKeyRule>(&chain.env(2, &transaction), &mut ledger, &body).unwrap();

    let account = ledger.account(&alice.address).unwrap();
    assert_eq!(
        account.auth(),
        &AuthRecord::KeyAndSecond {
            account: alice.key.clone(),
            second: second.key.clone()
        }
    );
    assert_eq!(account.nonce(), 1);
    assert_eq!(
        memberships(&ledger, &alice),
        BTreeSet::from([Membership {
            role: MembershipRole::Account,
            holder: alice.address
        }])
    );
    assert!(has(&ledger, &second, MembershipRole::Second, &alice));
    assert!(has(&ledger, &second, MembershipRole::Proven, &alice));

    // A second one is refused, and the refusal changes nothing.
    let builder = chain.builder(alice.address, 2);
    let proven = builder.prove(KeyRole::Second, &third.secret).unwrap();
    let unsigned = builder.second_key_register(proven).unwrap();
    let transaction = builder
        .sign(&unsigned, &[alice.member(0), second.member(1)])
        .unwrap();
    let body = second_key_body(&transaction.unsigned().operation);
    let before = ledger.clone();
    let error = run::<SecondKeyRule>(&chain.env(3, &transaction), &mut ledger, &body).unwrap_err();
    assert_eq!(error.code(), Some("second_key_exists"));
    assert_eq!(ledger, before);
}

#[test]
fn a_rotation_replaces_the_key_and_the_index_follows() {
    let chain = Chain::new();
    let (alice, second, third, fourth) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    let mut ledger = funded(&alice);

    let apply =
        |ledger: &mut Ledger, nonce: u64, target: RotateTarget, new: &Actor, signers: &[&Actor]| {
            let builder = chain.builder(alice.address, nonce);
            let proven = builder.prove(target.proof_role(), &new.secret).unwrap();
            let unsigned = builder.key_rotate(target, proven).unwrap();
            let keys: Vec<_> = signers
                .iter()
                .enumerate()
                .map(|(member, actor)| actor.member(u8::try_from(member).unwrap()))
                .collect();
            let transaction = builder.sign(&unsigned, &keys).unwrap();
            let body = rotation_body(&transaction.unsigned().operation);
            run::<KeyRotateRule>(&chain.env(2, &transaction), ledger, &body)
        };

    // The account has its first key and a second one.
    let builder = chain.builder(alice.address, 1);
    let proven = builder.prove(KeyRole::Second, &second.secret).unwrap();
    let unsigned = builder.second_key_register(proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = second_key_body(&transaction.unsigned().operation);
    run::<SecondKeyRule>(&chain.env(2, &transaction), &mut ledger, &body).unwrap();

    // Target 1: the old second key keeps its proven membership and loses the second one.
    apply(
        &mut ledger,
        2,
        RotateTarget::Second,
        &third,
        &[&alice, &second],
    )
    .unwrap();
    assert!(!has(&ledger, &second, MembershipRole::Second, &alice));
    assert!(has(&ledger, &second, MembershipRole::Proven, &alice));
    assert!(has(&ledger, &third, MembershipRole::Second, &alice));
    assert!(has(&ledger, &third, MembershipRole::Proven, &alice));

    // Target 0: the first key had no proof, so it leaves the index altogether.
    apply(
        &mut ledger,
        3,
        RotateTarget::Account,
        &fourth,
        &[&alice, &third],
    )
    .unwrap();
    assert!(
        ledger
            .key_index()
            .memberships(&alice.key.key_id())
            .is_none()
    );
    assert!(has(&ledger, &fourth, MembershipRole::Account, &alice));
    assert!(has(&ledger, &fourth, MembershipRole::Proven, &alice));
    assert_eq!(
        ledger.account(&alice.address).unwrap().auth(),
        &AuthRecord::KeyAndSecond {
            account: fourth.key.clone(),
            second: third.key.clone()
        }
    );

    // A proven key stays reserved for ever, the sender's own retired key included.
    let error = apply(
        &mut ledger,
        4,
        RotateTarget::Second,
        &second,
        &[&alice, &third],
    )
    .unwrap_err();
    assert_eq!(error.code(), Some("key_in_use"));
    // The first key left the index, so it may come back.
    apply(
        &mut ledger,
        4,
        RotateTarget::Account,
        &alice,
        &[&alice, &third],
    )
    .unwrap();
    assert!(has(&ledger, &alice, MembershipRole::Account, &alice));
}

#[test]
fn a_first_transaction_rotation_binds_the_carried_key_and_replaces_it() {
    let chain = Chain::new();
    let (alice, new) = (Actor::new(), Actor::new());
    let mut ledger = funded(&alice);

    let builder = chain.builder(alice.address, 1);
    let proven = builder.prove(KeyRole::Account, &new.secret).unwrap();
    let unsigned = builder.key_rotate(RotateTarget::Account, proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = rotation_body(&transaction.unsigned().operation);
    run::<KeyRotateRule>(&chain.env(2, &transaction), &mut ledger, &body).unwrap();

    assert_eq!(
        ledger.account(&alice.address).unwrap().auth(),
        &AuthRecord::Key(new.key.clone())
    );
    assert!(
        ledger
            .key_index()
            .memberships(&alice.key.key_id())
            .is_none()
    );
    assert!(has(&ledger, &new, MembershipRole::Account, &alice));
    assert!(has(&ledger, &new, MembershipRole::Proven, &alice));

    // The carried key itself is no rotation target, and a first transaction has no second key.
    let mut fresh = funded(&alice);
    let builder = chain.builder(alice.address, 1);
    let same = builder.prove(KeyRole::Account, &alice.secret).unwrap();
    let unsigned = builder.key_rotate(RotateTarget::Account, same).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = rotation_body(&transaction.unsigned().operation);
    let error = run::<KeyRotateRule>(&chain.env(2, &transaction), &mut fresh, &body).unwrap_err();
    assert_eq!(error.code(), Some("key_unchanged"));
    let proven = builder.prove(KeyRole::Second, &new.secret).unwrap();
    let unsigned = builder.key_rotate(RotateTarget::Second, proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = rotation_body(&transaction.unsigned().operation);
    let error = run::<KeyRotateRule>(&chain.env(2, &transaction), &mut fresh, &body).unwrap_err();
    assert_eq!(error.code(), Some("no_second_key"));
}

#[test]
fn a_multisig_registration_converts_the_account_and_touches_only_its_own_memberships() {
    let chain = Chain::new();
    let (alice, bob, second) = (Actor::new(), Actor::new(), Actor::new());
    let members: Vec<Actor> = (0..4).map(|_| Actor::new()).collect();
    let mut ledger = funded(&alice);
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1_000))
        .unwrap();
    ledger
        .credit(bob.address, AssetId::ROOT, Amount::new(1_000))
        .unwrap();

    // Alice has a key and a second key, then converts to 2 of members 0, 1 and 2.
    let builder = chain.builder(alice.address, 1);
    let proven = builder.prove(KeyRole::Second, &second.secret).unwrap();
    let unsigned = builder.second_key_register(proven).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let body = second_key_body(&transaction.unsigned().operation);
    run::<SecondKeyRule>(&chain.env(2, &transaction), &mut ledger, &body).unwrap();

    let builder = chain.builder(alice.address, 2);
    let keys: Vec<_> = members[..3].iter().map(|m| m.key.clone()).collect();
    let unsigned = builder.multisig_register(2, &keys).unwrap();
    let transaction = builder
        .sign(&unsigned, &[alice.member(0), second.member(1)])
        .unwrap();
    let body = registration_body(&transaction.unsigned().operation);
    run::<MultisigRegisterRule>(&chain.env(3, &transaction), &mut ledger, &body).unwrap();

    assert_eq!(
        ledger.account(&alice.address).unwrap().auth(),
        &AuthRecord::Multisig {
            threshold: 2,
            members: keys.clone()
        }
    );
    // The account key and the second key left the index (the second key keeps its proof).
    assert!(
        ledger
            .key_index()
            .memberships(&alice.key.key_id())
            .is_none()
    );
    assert!(!has(&ledger, &second, MembershipRole::Second, &alice));
    assert!(has(&ledger, &second, MembershipRole::Proven, &alice));
    for member in &members[..3] {
        assert!(has(&ledger, member, MembershipRole::Member, &alice));
    }

    // Bob, a first-time sender, names member 0 too: a key may belong to several multisig accounts,
    // and a member membership never blocks the first use of a key as an account key.
    let builder = chain.builder(bob.address, 1);
    let bob_keys = vec![members[0].key.clone(), members[3].key.clone()];
    let unsigned = builder.multisig_register(1, &bob_keys).unwrap();
    let transaction = builder.sign(&unsigned, &[bob.member(0)]).unwrap();
    let body = registration_body(&transaction.unsigned().operation);
    run::<MultisigRegisterRule>(&chain.env(3, &transaction), &mut ledger, &body).unwrap();
    assert!(has(&ledger, &members[0], MembershipRole::Member, &alice));
    assert!(has(&ledger, &members[0], MembershipRole::Member, &bob));

    // Alice registers again: members 1, 2 and 3. Member 0 loses her membership and keeps Bob's.
    let builder = chain.builder(alice.address, 3);
    let keys: Vec<_> = members[1..].iter().map(|m| m.key.clone()).collect();
    let unsigned = builder.multisig_register(3, &keys).unwrap();
    let transaction = builder
        .sign(&unsigned, &[members[0].member(0), members[1].member(1)])
        .unwrap();
    let body = registration_body(&transaction.unsigned().operation);
    run::<MultisigRegisterRule>(&chain.env(4, &transaction), &mut ledger, &body).unwrap();
    assert!(!has(&ledger, &members[0], MembershipRole::Member, &alice));
    assert!(has(&ledger, &members[0], MembershipRole::Member, &bob));
    for member in &members[1..] {
        assert!(has(&ledger, member, MembershipRole::Member, &alice));
    }

    // A member that is another account's current account key is refused. Carol's first
    // transaction (a burn) binds her key; Bob's key is gone from the index with his conversion.
    let carol = Actor::new();
    ledger
        .record_issued(AssetId::ROOT, Amount::new(BURN_MINIMUM))
        .unwrap();
    ledger
        .credit(carol.address, AssetId::ROOT, Amount::new(BURN_MINIMUM))
        .unwrap();
    let builder = chain.builder(carol.address, 1);
    let unsigned = builder.burn(Amount::new(BURN_MINIMUM)).unwrap();
    let transaction = builder.sign(&unsigned, &[carol.member(0)]).unwrap();
    let Operation::Burn(burn) = &transaction.unsigned().operation else {
        panic!("not a burn")
    };
    run::<BurnRule>(&chain.env(4, &transaction), &mut ledger, burn).unwrap();
    assert!(has(&ledger, &carol, MembershipRole::Account, &carol));

    let builder = chain.builder(alice.address, 4);
    let unsigned = builder
        .multisig_register(1, &[members[1].key.clone(), carol.key.clone()])
        .unwrap();
    let transaction = builder.sign(&unsigned, &[members[1].member(0)]).unwrap();
    let body = registration_body(&transaction.unsigned().operation);
    let error =
        run::<MultisigRegisterRule>(&chain.env(5, &transaction), &mut ledger, &body).unwrap_err();
    assert_eq!(error.code(), Some("key_in_use"));
    // Bob's conversion took his account key out of the index.
    assert!(ledger.key_index().memberships(&bob.key.key_id()).is_none());
}
