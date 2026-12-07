//! Shared transaction handler signature tests. The error type carries the
//! stable codes, the staged judgement is reached through the one implementation of the state's
//! seam, and the typed `NotYetBuilt` error is not a refusal. The rules themselves are tested in
//! files of their own. The transaction here is built and signed with a real key; nothing is altered.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::errors::{NotYetBuilt, StateError};
use heartwood_state::finality::stall::Pause;
use heartwood_state::{ApplyContext, BlockScope, Ledger, Refusal, Rejection, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::{TxEnv, registry};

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

#[test]
fn errors_carry_the_stable_codes() {
    assert_eq!(TxError::from(Refusal::BadNonce).code(), Some("bad_nonce"));
    assert_eq!(TxError::Unjudged.code(), None);
    assert!(TxError::Unjudged.is_unjudged());
    assert!(!TxError::from(Refusal::BadNonce).is_unjudged());
    // A rule of the state that refuses keeps its code through the conversion.
    assert_eq!(
        TxError::from(StateError::Refused(Refusal::NameTaken)),
        TxError::Refused(Refusal::NameTaken)
    );
    assert_eq!(
        TxError::from(StateError::AmountOverflow).code(),
        Some("amount_overflow")
    );
    let unbuilt = TxError::from(NotYetBuilt::new("x"));
    assert_eq!(
        unbuilt.code(),
        None,
        "a missing implementation is not a refusal"
    );
    assert!(!unbuilt.is_unjudged());
}

#[test]
fn the_witness_verdicts_map_to_refusals() {
    use heartwood_crypto::transactions::VerifyError;
    assert_eq!(
        TxError::from(VerifyError::WitnessMembers).code(),
        Some("witness_members")
    );
    assert_eq!(
        TxError::from(VerifyError::BadSignature { member: 0 }).code(),
        Some("bad_signature")
    );
    assert_eq!(TxError::from(VerifyError::Unavailable), TxError::Unjudged);
}

#[test]
fn a_transaction_reaches_its_rule() {
    selftest::run().expect("the verifier's self-test");
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("a valid milestone file");
    let params: &Params = milestones.at(2);
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let rules = TxRules::default();
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let sender = Address::from_public_key(&public_key_of(&secret));
    let builder = Builder::new(sender, 1, Amount::new(0), &scope, &rules);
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
        .expect("a signed burn");

    let ctx = ApplyContext {
        height: 2,
        params,
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let mut ledger = Ledger::new();
    let error = Handlers
        .apply(
            &ctx,
            &mut ledger,
            &transaction,
            &mut BlockScope::plain(Pause::Free),
        )
        .expect_err("an unset minimum");
    // The common checks and the dispatch are built: the transaction passes its witness and reaches
    // the burn rule, which reports the unset milestone value as a broken invariant, not a refusal.
    assert_eq!(error.code(), None);
    assert!(
        matches!(error, TxError::State(StateError::Invariant(_))),
        "{error:?}"
    );

    // The dispatch reaches the rule of the operation. The burn rule is built: this milestone does
    // not set `burn.minimumAmount`, which the rule reports as a broken invariant, and the amount
    // the burn moves is its own.
    let env = TxEnv {
        ctx,
        transaction: &transaction,
        sender,
        nonce: 1,
        carried_key: transaction.carried_key(),
    };
    let operation = &transaction.unsigned().operation;
    let error = registry::check(&env, &ledger, operation).expect_err("an unset minimum");
    assert!(
        matches!(error, TxError::State(StateError::Invariant(_))),
        "{error:?}"
    );
    assert_eq!(
        registry::root_moved(operation).expect("the amount"),
        Amount::new(20_000_000_000_000_000)
    );
}
