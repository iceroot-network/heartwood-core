//! `NAME_REGISTER` and `NAME_CLAIM` against the ledger: the effects of the two rules, and a claim
//! judged and applied through all three of its steps (the state rules, the authorization, the
//! effects) with an honest authorization of the holder's real key.
//!
//! These tests need the ledger's glue (`modify_account`, `register_name`, `transfer_name`, which
//! the integrator writes after the record groups merge) and are ignored until then; run them with
//! `cargo test -p heartwood-transactions --test name_ledger -- --include-ignored`. The transaction
//! that carries the operation is an ordinary signed burn: the rules read only the sender, the
//! nonce and the height from the environment, and the staged judgement of whole transactions is
//! another group's. `ledger::Ledger::register_name` and `transfer_name` are expected to call
//! `NameRegistry::register_on` and `transfer_on` after journaling the images.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{AuthorizationEntry, NameClaim, Operation};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, Name, SigningContext, SigningScope, signing,
};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::names::claim::NameClaimRule;
use heartwood_transactions::handlers::names::register::NameRegisterRule;
use heartwood_transactions::handlers::{OperationRule, TxEnv};

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85}, "names.listVersion": 1}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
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

fn with_env<R>(sender: Address, nonce: u64, height: u32, f: impl FnOnce(&TxEnv<'_>) -> R) -> R {
    selftest::run().expect("the verifier's self-test");
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("milestones");
    let params: &Params = milestones.at(2);
    let scope = scope();
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let rules = TxRules::default();
    let builder = Builder::new(
        Address::from_public_key(&public_key_of(&secret)),
        1,
        Amount::new(0),
        &scope,
        &rules,
    );
    let unsigned = builder
        .burn(Amount::new(20_000_000_000_000_000))
        .expect("a burn");
    let transaction: Transaction<Operation> = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &secret,
            }],
        )
        .expect("signed");
    let env = TxEnv {
        ctx: ApplyContext {
            height,
            params,
            scope: &scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        },
        transaction: &transaction,
        sender,
        nonce,
        carried_key: None,
    };
    f(&env)
}

/// A claim of `alice` by `claimant` with the honest authorization of the holder's account key.
fn honest_claim(
    holder_secret: &AnySecretKey,
    holder: &Address,
    claimant: &Address,
    holder_nonce: u64,
    expiry: u32,
) -> NameClaim {
    let scope = scope();
    let message = signing::name_transfer_message(
        &name("alice"),
        holder,
        claimant,
        holder_nonce,
        expiry,
        &scope.chain,
        scope.context,
    );
    selftest::run().expect("the verifier's self-test");
    NameClaim {
        name: "alice".to_string(),
        holder: *holder.as_bytes(),
        holder_nonce,
        expiry,
        authorization: vec![AuthorizationEntry {
            member: 0,
            signature: signing::sign(holder_secret, &message).expect("a signature"),
        }],
    }
}

#[test]
fn a_registration_gives_the_sender_the_name_and_a_record() {
    let mut ledger = Ledger::new();
    let sender = address(1);
    with_env(sender, 1, 7, |env| {
        let body = "alice".to_string();
        NameRegisterRule::check(env, &ledger, &body).expect("a free name");
        NameRegisterRule::effects(env, &mut ledger, &body).expect("effects");
    });
    assert_eq!(
        ledger.account(&sender).and_then(|a| a.name()),
        Some(&name("alice"))
    );
    let record = ledger.names().get(&name("alice")).expect("a record");
    assert_eq!(record.holder, sender);
    assert_eq!(
        (
            record.registered_at,
            record.transfer_count,
            record.last_claim_at
        ),
        (7, 0, 0)
    );
    // The name is taken now, and the sender cannot take a second one.
    with_env(sender, 2, 8, |env| {
        for text in ["alice", "bob"] {
            let err = NameRegisterRule::check(env, &ledger, &text.to_string()).unwrap_err();
            assert_eq!(err.code(), Some("already_has_name"), "{text}");
        }
    });
}

#[test]
fn a_claim_with_the_holders_authorization_moves_the_name() {
    let mut ledger = Ledger::new();
    let holder = address(1);
    let claimant = address(2);
    let holder_secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    ledger
        .register_name(name("alice"), holder, 3)
        .expect("a name");
    ledger
        .modify_account(holder, |account| {
            account.set_nonce(4);
            account.set_auth(AuthRecord::Key(public_key_of(&holder_secret)));
            Ok(())
        })
        .expect("holder");
    let body = honest_claim(&holder_secret, &holder, &claimant, 4, 100);
    with_env(claimant, 1, 20, |env| {
        NameClaimRule::check(env, &ledger, &body).expect("the state rules");
        NameClaimRule::verify_embedded(env, &ledger, &body).expect("the authorization");
        NameClaimRule::effects(env, &mut ledger, &body).expect("effects");
    });
    assert_eq!(
        ledger.account(&claimant).and_then(|a| a.name()),
        Some(&name("alice"))
    );
    let old = ledger.account(&holder).expect("the holder still exists");
    assert!(old.name().is_none());
    assert_eq!(old.nonce(), 5, "the holder's nonce grew by one");
    let record = ledger.names().get(&name("alice")).expect("a record");
    assert_eq!(record.holder, claimant);
    assert_eq!(
        (
            record.registered_at,
            record.transfer_count,
            record.last_claim_at
        ),
        (3, 1, 20)
    );
    // The same authorization is void now: the holder's nonce moved on.
    with_env(address(3), 1, 21, |env| {
        let again = NameClaim {
            holder: *claimant.as_bytes(),
            ..body.clone()
        };
        let err = NameClaimRule::check(env, &ledger, &again).unwrap_err();
        assert_eq!(err.code(), Some("stale_authorization"));
    });
}

#[test]
fn the_rules_read_the_height_and_the_nonce_of_the_environment() {
    let mut ledger = Ledger::new();
    let holder = address(1);
    ledger
        .register_name(name("alice"), holder, 3)
        .expect("a name");
    ledger
        .modify_account(holder, |account| {
            account.set_nonce(4);
            Ok(())
        })
        .expect("holder");
    // The substring rule applies in a block above 1 and is lifted in the genesis block only.
    let body = "myiceroot".to_string();
    with_env(address(2), 1, 2, |env| {
        let err = NameRegisterRule::check(env, &ledger, &body).unwrap_err();
        assert_eq!(err.code(), Some("name_forbidden_substring"));
    });
    with_env(address(2), 1, 1, |env| {
        NameRegisterRule::check(env, &ledger, &body).expect("lifted at height 1");
    });
    // A claim is judged by the nonce of its own transaction and the block's height.
    let holder_secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let claim = honest_claim(&holder_secret, &holder, &address(2), 4, 20);
    with_env(address(2), 2, 10, |env| {
        let err = NameClaimRule::check(env, &ledger, &claim).unwrap_err();
        assert_eq!(err.code(), Some("claim_not_first"));
    });
    with_env(address(2), 1, 20, |env| {
        let err = NameClaimRule::check(env, &ledger, &claim).unwrap_err();
        assert_eq!(err.code(), Some("authorization_expired"));
    });
    with_env(address(2), 1, 19, |env| {
        NameClaimRule::check(env, &ledger, &claim).expect("one block before the expiry");
    });
}
