//! The validator operations against the ledger: registration, the key updates and the enactment of
//! a pending consensus key, resignation, share terms, shared node keys and the undo.
//!
//! The tests that change the ledger need its glue (`modify_account`, `insert_validator`,
//! `modify_validator`, `add_membership`, `register_name`, `enact_pending_keys`, which the integrator
//! writes after the record groups merge) and are ignored until then; run them with
//! `cargo test -p heartwood-transactions --test id2e_ledger -- --include-ignored`. The proofs are real
//! ones made by the keys' holders for the role, account and nonce of the transaction that carries
//! them; the stage-5 tests below accept them, and no other proof is ever made.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{
    Operation, ProvenKey, ResignKind, ShareTerms, ValidatorKeyUpdate, ValidatorRegistration,
};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyRole, Name, SigningContext, SigningScope,
};
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::round_state::enactment_round;
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::core::validator_registration::ValidatorRegistrationRule;
use heartwood_transactions::handlers::core::validator_resignation::ValidatorResignationRule;
use heartwood_transactions::handlers::core::validator_update::ValidatorUpdateRule;
use heartwood_transactions::handlers::share_declare::ShareDeclareRule;
use heartwood_transactions::handlers::{OperationRule, TxEnv};

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 3, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5,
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

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

/// Run `f` with the environment of a transaction of `sender` with `nonce` at `height`, and the
/// builder of that sender and nonce (the proofs it makes are bound to them).
fn with_env<R>(
    sender: Address,
    nonce: u64,
    height: u32,
    f: impl FnOnce(&TxEnv<'_>, &Builder<'_>) -> R,
) -> R {
    selftest::run().expect("the verifier's self-test");
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("milestones");
    let params: &Params = milestones.at(height);
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let rules = TxRules::default();
    let builder = Builder::new(sender, nonce, Amount::new(0), &scope, &rules);
    // The rules read only the sender, the nonce and the context; any signed transaction will do.
    let signer = secret();
    let own = Builder::new(
        Address::from_public_key(&public_key_of(&signer)),
        1,
        Amount::new(0),
        &scope,
        &rules,
    );
    let unsigned = own
        .burn(Amount::new(20_000_000_000_000_000))
        .expect("a burn");
    let transaction: Transaction<Operation> = own
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &signer,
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
    f(&env, &builder)
}

fn proven(builder: &Builder<'_>, role: KeyRole, secret: &AnySecretKey) -> ProvenKey {
    builder.prove(role, secret).expect("a proof")
}

fn registration(
    builder: &Builder<'_>,
    name: Option<&str>,
    consensus: &AnySecretKey,
    node: &AnySecretKey,
) -> ValidatorRegistration {
    ValidatorRegistration {
        name: name.map(str::to_string),
        consensus: proven(builder, KeyRole::Consensus, consensus),
        node: proven(builder, KeyRole::Node, node),
    }
}

fn kid(secret: &AnySecretKey) -> heartwood_primitives::KeyId {
    public_key_of(secret).key_id()
}

fn has(ledger: &Ledger, secret: &AnySecretKey, role: MembershipRole, holder: Address) -> bool {
    ledger
        .key_index()
        .memberships(&kid(secret))
        .is_some_and(|set| set.contains(&Membership::new(role, holder)))
}

#[test]
fn the_proofs_of_a_registration_and_of_an_update_are_accepted_for_their_role_account_and_nonce() {
    let sender = address(1);
    let (c, n) = (secret(), secret());
    with_env(sender, 1, 5, |env, builder| {
        let body = registration(builder, Some("alpha"), &c, &n);
        ValidatorRegistrationRule::verify_embedded(env, &Ledger::new(), &body).expect("accepted");
    });
    with_env(sender, 2, 5, |env, builder| {
        for role in [KeyRole::Consensus, KeyRole::Node] {
            let body = ValidatorKeyUpdate {
                role,
                key: proven(builder, role, &c),
            };
            ValidatorUpdateRule::verify_embedded(env, &Ledger::new(), &body).expect("accepted");
        }
    });
}

#[test]
fn a_sender_that_is_no_validator_is_refused_by_the_update_the_resignation_and_the_share() {
    let sender = address(1);
    let ledger = Ledger::new();
    let key = secret();
    with_env(sender, 2, 5, |env, builder| {
        let update = ValidatorKeyUpdate {
            role: KeyRole::Node,
            key: proven(builder, KeyRole::Node, &key),
        };
        let code = |result: Result<(), heartwood_transactions::errors::TxError>| {
            result.unwrap_err().code()
        };
        assert_eq!(
            code(ValidatorUpdateRule::check(env, &ledger, &update)),
            Some("not_validator")
        );
        assert_eq!(
            code(ValidatorResignationRule::check(
                env,
                &ledger,
                &ResignKind::Temporary
            )),
            Some("not_validator")
        );
        let terms = ShareTerms {
            share_basis_points: 100,
            interval_days: 1,
            payout: [7; 32],
        };
        assert_eq!(
            code(ShareDeclareRule::check(env, &ledger, &terms)),
            Some("not_validator")
        );
    });
}

#[test]
fn a_registration_makes_a_validator_with_its_name_keys_and_memberships() {
    let mut ledger = Ledger::new();
    let sender = address(1);
    let (c, n) = (secret(), secret());
    with_env(sender, 1, 5, |env, builder| {
        let body = registration(builder, Some("alpha"), &c, &n);
        ValidatorRegistrationRule::check(env, &ledger, &body).unwrap();
        ValidatorRegistrationRule::effects(env, &mut ledger, &body).unwrap();
    });
    let record = ledger.validators().get(&sender).expect("a validator");
    assert_eq!(record.name.as_str(), "alpha");
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!(record.registered, 5);
    assert_eq!(record.keys.consensus.since, 5);
    assert_eq!(record.keys.node.since, 5);
    assert!(record.keys.pending_consensus.is_none() && record.terms.is_none());
    let account = ledger.account(&sender).expect("the account");
    assert!(account.ever_validator());
    assert_eq!(account.name().map(|name| name.as_str()), Some("alpha"));
    assert_eq!(
        ledger
            .names()
            .get(&Name::new("alpha").expect("a name"))
            .unwrap()
            .holder,
        sender
    );
    assert!(has(&ledger, &c, MembershipRole::Consensus, sender));
    assert!(has(&ledger, &n, MembershipRole::Node, sender));
    ledger
        .key_index()
        .check_validators(ledger.validators())
        .unwrap();

    // The same sender cannot register twice; a held name is used by a registration without one.
    with_env(sender, 2, 6, |env, builder| {
        let body = registration(builder, None, &secret(), &secret());
        assert_eq!(
            ValidatorRegistrationRule::check(env, &ledger, &body)
                .unwrap_err()
                .code(),
            Some("already_validator")
        );
    });
}

#[test]
fn two_validators_share_a_node_key_and_a_consensus_key_is_one_validators_alone() {
    let mut ledger = Ledger::new();
    let (first, second) = (address(1), address(2));
    let (c1, c2, shared) = (secret(), secret(), secret());
    with_env(first, 1, 5, |env, builder| {
        let body = registration(builder, Some("alpha"), &c1, &shared);
        ValidatorRegistrationRule::check(env, &ledger, &body).unwrap();
        ValidatorRegistrationRule::effects(env, &mut ledger, &body).unwrap();
    });
    // The second registration carries its own proof of the shared node key, bound to its account.
    with_env(second, 1, 6, |env, builder| {
        let body = registration(builder, Some("bravo"), &c2, &shared);
        ValidatorRegistrationRule::check(env, &ledger, &body).unwrap();
        ValidatorRegistrationRule::verify_embedded(env, &ledger, &body).unwrap();
        ValidatorRegistrationRule::effects(env, &mut ledger, &body).unwrap();
    });
    assert!(has(&ledger, &shared, MembershipRole::Node, first));
    assert!(has(&ledger, &shared, MembershipRole::Node, second));
    // A third validator cannot take either consensus key, nor use a consensus key as its node key,
    // nor the shared node key as its consensus key.
    let third = address(3);
    with_env(third, 1, 7, |env, builder| {
        let by_consensus = registration(builder, Some("charlie"), &c1, &secret());
        let by_shared = registration(builder, Some("charlie"), &shared, &secret());
        let as_node = registration(builder, Some("charlie"), &secret(), &c2);
        for body in [by_consensus, by_shared, as_node] {
            assert_eq!(
                ValidatorRegistrationRule::check(env, &ledger, &body)
                    .unwrap_err()
                    .code(),
                Some("key_in_use")
            );
        }
    });
    ledger
        .key_index()
        .check_validators(ledger.validators())
        .unwrap();
}

#[test]
fn a_node_key_is_replaced_at_once_and_a_consensus_key_waits_for_its_round() {
    let mut ledger = Ledger::new();
    let sender = address(1);
    let (c, n) = (secret(), secret());
    with_env(sender, 1, 1, |env, builder| {
        let body = registration(builder, Some("alpha"), &c, &n);
        ValidatorRegistrationRule::effects(env, &mut ledger, &body).unwrap();
    });
    let (n2, c2, c3) = (secret(), secret(), secret());
    // Node key at height 2: in force at once; the old membership stays.
    with_env(sender, 2, 2, |env, builder| {
        let body = ValidatorKeyUpdate {
            role: KeyRole::Node,
            key: proven(builder, KeyRole::Node, &n2),
        };
        ValidatorUpdateRule::check(env, &ledger, &body).unwrap();
        ValidatorUpdateRule::effects(env, &mut ledger, &body).unwrap();
    });
    let record = ledger.validators().get(&sender).unwrap();
    assert_eq!(record.keys.node.key, public_key_of(&n2));
    assert_eq!(record.keys.node.since, 2);
    assert!(has(&ledger, &n, MembershipRole::Node, sender));
    assert!(has(&ledger, &n2, MembershipRole::Node, sender));
    // The old node key may come back; the current one may not.
    with_env(sender, 3, 2, |env, builder| {
        let again = ValidatorKeyUpdate {
            role: KeyRole::Node,
            key: proven(builder, KeyRole::Node, &n2),
        };
        assert_eq!(
            ValidatorUpdateRule::check(env, &ledger, &again)
                .unwrap_err()
                .code(),
            Some("key_unchanged")
        );
        let back = ValidatorKeyUpdate {
            role: KeyRole::Node,
            key: proven(builder, KeyRole::Node, &n),
        };
        ValidatorUpdateRule::check(env, &ledger, &back).unwrap();
    });
    // Consensus key in the last block of round 1 (height 3 with 3 seats): enacted at round 3.
    with_env(sender, 3, 3, |env, builder| {
        let body = ValidatorKeyUpdate {
            role: KeyRole::Consensus,
            key: proven(builder, KeyRole::Consensus, &c2),
        };
        ValidatorUpdateRule::check(env, &ledger, &body).unwrap();
        ValidatorUpdateRule::effects(env, &mut ledger, &body).unwrap();
    });
    let record = ledger.validators().get(&sender).unwrap();
    assert_eq!(record.keys.consensus.key, public_key_of(&c));
    let (pending, round) = record.keys.pending_consensus.clone().unwrap();
    assert_eq!(pending.key, public_key_of(&c2));
    assert_eq!(pending.since, 3);
    assert_eq!(round, enactment_round(3, 3).unwrap());
    assert_eq!(round, 3);
    assert!(has(&ledger, &c2, MembershipRole::Consensus, sender));
    // A second consensus update while one is pending.
    with_env(sender, 4, 4, |env, builder| {
        let body = ValidatorKeyUpdate {
            role: KeyRole::Consensus,
            key: proven(builder, KeyRole::Consensus, &c3),
        };
        assert_eq!(
            ValidatorUpdateRule::check(env, &ledger, &body)
                .unwrap_err()
                .code(),
            Some("update_pending")
        );
        // The pending key itself is reserved already.
        let pending_again = ValidatorKeyUpdate {
            role: KeyRole::Consensus,
            key: proven(builder, KeyRole::Consensus, &c2),
        };
        assert_eq!(
            ValidatorUpdateRule::check(env, &ledger, &pending_again)
                .unwrap_err()
                .code(),
            Some("key_in_use")
        );
    });
    // Round 2 enacts nothing; round 3 enacts the key; reverting the round start restores it.
    assert!(ledger.enact_pending_keys(2).unwrap().is_empty());
    ledger.begin_scope();
    assert_eq!(ledger.enact_pending_keys(3).unwrap(), vec![sender]);
    let enacted = ledger.validators().get(&sender).unwrap();
    assert_eq!(enacted.keys.consensus.key, public_key_of(&c2));
    assert!(enacted.keys.pending_consensus.is_none());
    let log = ledger.end_scope();
    ledger.restore(&log).unwrap();
    assert!(
        ledger
            .validators()
            .get(&sender)
            .unwrap()
            .keys
            .pending_consensus
            .is_some()
    );
    ledger
        .key_index()
        .check_validators(ledger.validators())
        .unwrap();
    ledger.validators().check(3).unwrap();
}

#[test]
fn resignation_and_share_terms_change_the_record_and_revert_with_the_scope() {
    let mut ledger = Ledger::new();
    let senders = [address(1), address(2), address(3), address(4)];
    let names = ["alpha", "bravo", "charlie", "delta"];
    for (sender, name) in senders.iter().zip(names) {
        with_env(*sender, 1, 1, |env, builder| {
            let body = registration(builder, Some(name), &secret(), &secret());
            ValidatorRegistrationRule::effects(env, &mut ledger, &body).unwrap();
        });
    }
    let first = senders[0];
    let before = ledger.clone();
    ledger.begin_scope();
    with_env(first, 2, 10, |env, _| {
        ValidatorResignationRule::check(env, &ledger, &ResignKind::Temporary).unwrap();
        ValidatorResignationRule::effects(env, &mut ledger, &ResignKind::Temporary).unwrap();
    });
    let record = ledger.validators().get(&first).unwrap();
    assert_eq!(record.status, ValidatorStatus::ResignedTemporarily);
    assert_eq!(record.resigned, 10);
    // Four active validators became three: the next resignation would leave two of three seats.
    with_env(senders[1], 2, 11, |env, _| {
        assert_eq!(
            ValidatorResignationRule::check(env, &ledger, &ResignKind::Temporary)
                .unwrap_err()
                .code(),
            Some("too_few_validators")
        );
    });
    // Revoke: refused at 15 ((15 - 1) - 10 = 4 is below the delay of 5), accepted at 16.
    with_env(first, 3, 15, |env, _| {
        assert_eq!(
            ValidatorResignationRule::check(env, &ledger, &ResignKind::Revoke)
                .unwrap_err()
                .code(),
            Some("revoke_too_early")
        );
    });
    with_env(first, 3, 16, |env, _| {
        ValidatorResignationRule::check(env, &ledger, &ResignKind::Revoke).unwrap();
        ValidatorResignationRule::effects(env, &mut ledger, &ResignKind::Revoke).unwrap();
    });
    let record = ledger.validators().get(&first).unwrap();
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!(record.resigned, 16);
    // Share terms replace the earlier terms.
    for (bp, days, height) in [(2_500u16, 7u8, 20u32), (0, 1, 21)] {
        let terms = ShareTerms {
            share_basis_points: bp,
            interval_days: days,
            payout: [9; 32],
        };
        with_env(first, 4, height, |env, _| {
            ShareDeclareRule::check(env, &ledger, &terms).unwrap();
            ShareDeclareRule::effects(env, &mut ledger, &terms).unwrap();
        });
        let stored = ledger
            .validators()
            .get(&first)
            .unwrap()
            .terms
            .clone()
            .unwrap();
        assert_eq!(
            (stored.share_bp, stored.interval_days, stored.changed_at),
            (bp, days, height)
        );
        assert_eq!(stored.payout, address(9));
    }
    // Reverting the scope puts the records back exactly.
    let log = ledger.end_scope();
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
}
