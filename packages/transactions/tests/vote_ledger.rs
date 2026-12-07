//! `VOTE` against the ledger: the effects of the rule and the incremental weights that follow them.
//!
//! These tests need the ledger's glue (`credit`, `modify_account`, `insert_validator`,
//! `register_name`, which the integrator writes after the record groups merge) and are ignored
//! until then; run them with `cargo test -p heartwood-transactions --test vote_ledger -- --include-ignored`.
//! The transaction that carries the vote is an ordinary signed burn: the rule's effects read only
//! the sender, and the staged judgement of whole transactions is another group's.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, Vote, VoteEntry as BodyEntry};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, Name, SigningContext, SigningScope,
};
use heartwood_state::accounts::vote_weights::{
    VoteWeightRules, VoteWeights, is_validator_account, vote_weights_at_snapshot,
};
use heartwood_state::validators::{
    KeyRecord, Production, ValidatorKeys, ValidatorRecord, ValidatorStatus,
};
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::group2::vote::VoteRule;
use heartwood_transactions::handlers::{OperationRule, TxEnv};

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85}}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn rules() -> VoteWeightRules {
    VoteWeightRules {
        supply_threshold_basis_points: 500,
    }
}

fn twenty() -> Vec<Name> {
    (b'a'..=b't')
        .map(|l| Name::from_bytes(&[l]).unwrap())
        .collect()
}

fn vote_of(names: &[Name], basis_points: u16) -> Vote {
    Vote {
        entries: names
            .iter()
            .map(|name| BodyEntry {
                name: name.as_str().to_string(),
                basis_points,
            })
            .collect(),
    }
}

fn with_env<R>(sender: Address, f: impl FnOnce(&TxEnv<'_>) -> R) -> R {
    selftest::run().expect("the verifier's self-test");
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("milestones");
    let params: &Params = milestones.at(2);
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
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
            height: 2,
            params,
            scope: &scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        },
        transaction: &transaction,
        sender,
        nonce: 1,
        carried_key: None,
    };
    f(&env)
}

fn ledger_with_validators(names: &[Name]) -> Ledger {
    let key = public_key_of(&AnySecretKey::MlDsa65(
        MlDsaSeed::generate().expect("a seed"),
    ));
    let mut ledger = Ledger::new();
    for (index, name) in names.iter().enumerate() {
        let holder = address(u8::try_from(index + 1).unwrap());
        let record = KeyRecord {
            key: key.clone(),
            since: 1,
        };
        ledger
            .register_name(name.clone(), holder, 1)
            .expect("a name");
        ledger
            .insert_validator(ValidatorRecord {
                account: holder,
                name: name.clone(),
                keys: ValidatorKeys {
                    consensus: record.clone(),
                    node: record,
                    pending_consensus: None,
                },
                status: ValidatorStatus::Active,
                resigned: 0,
                terms: None,
                registered: 1,
                production: Production::default(),
            })
            .expect("a validator");
    }
    ledger
}

#[test]
fn a_vote_is_stored_replaced_and_withdrawn_and_the_weights_follow() {
    let names = twenty();
    let mut ledger = ledger_with_validators(&names);
    let voter = address(100);
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1_000_000))
        .unwrap();
    ledger
        .credit(voter, AssetId::ROOT, Amount::new(2_000))
        .unwrap();

    with_env(voter, |env| {
        let first = vote_of(&names, 500);
        VoteRule::check(env, &ledger, &first).unwrap();
        VoteRule::effects(env, &mut ledger, &first).unwrap();
        assert_eq!(ledger.account(&voter).unwrap().vote().unwrap().len(), 20);
        assert_eq!(ledger.vote_weights().weight(&names[0]), Amount::new(100));
        assert_eq!(
            ledger
                .vote_weights()
                .at_snapshot(&ledger, &rules())
                .unwrap(),
            vote_weights_at_snapshot(&ledger, &rules()).unwrap(),
        );

        // The same vote again is refused; a balance change moves every weight.
        assert_eq!(
            VoteRule::check(env, &ledger, &first).unwrap_err().code(),
            Some("vote_unchanged")
        );
        ledger
            .credit(voter, AssetId::ROOT, Amount::new(2_000))
            .unwrap();
        assert_eq!(ledger.vote_weights().weight(&names[0]), Amount::new(200));

        // A withdrawal removes the vote and every weight.
        let withdrawal = Vote::default();
        VoteRule::check(env, &ledger, &withdrawal).unwrap();
        VoteRule::effects(env, &mut ledger, &withdrawal).unwrap();
        assert!(ledger.account(&voter).unwrap().vote().is_none());
        assert_eq!(ledger.vote_weights(), &VoteWeights::new());
        assert_eq!(
            VoteRule::check(env, &ledger, &withdrawal)
                .unwrap_err()
                .code(),
            Some("no_vote_to_withdraw")
        );
    });
}

#[test]
fn a_validator_account_is_known_by_its_standing() {
    let names = twenty();
    let ledger = ledger_with_validators(&names);
    assert!(is_validator_account(ledger.validators(), &address(1)));
    assert!(!is_validator_account(ledger.validators(), &address(100)));
}
