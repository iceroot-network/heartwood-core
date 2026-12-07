//! Group ID2-B: a block's transactions and the producer's payout.
//!
//! `apply_transactions` is driven with a handler of the test's own that records what it saw and
//! refuses a chosen transaction; the transactions are the valid ones of the stored vector chains
//! (decoded, nothing altered) and, for the fee overflow, two ordinary burns signed by a freshly
//! generated key. The payout's effects and the production counters are checked as values; the
//! ledger glue that applies them is the integrator's (see the report).

#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;

use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::TxRules;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::block_state::{apply_transactions, count_block, payout_effects, total_fee};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::errors::{ApplyError, StateError};
use heartwood_state::finality::stall::Pause;
use heartwood_state::validators::Production;
use heartwood_state::{ApplyContext, BlockScope, Ledger, Rejection, TransactionHandlers};
use thiserror::Error;

const IDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id");

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn amount(units: u128) -> Amount {
    Amount::new(units)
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

fn milestones() -> Milestones {
    Milestones::load(
        r#"{"milestones": [{"height": 1, "activeValidators": 3, "blockTime": 8,
            "feeBasisPoints": 9000}]}"#,
        Hrp::Tice,
    )
    .expect("a valid milestone file")
}

/// The valid transactions of the first blocks of the stored `tour` chain.
fn stored_transactions() -> Vec<Transaction<Operation>> {
    let text = std::fs::read_to_string(format!("{IDS}/chains/tour.json")).expect("chain");
    let chain: serde_json::Value = serde_json::from_str(&text).expect("json");
    let rules = TxRules::default();
    let mut out = Vec::new();
    for hex_block in chain["blocks"].as_array().expect("blocks") {
        let wire = hex::decode(hex_block.as_str().expect("hex")).expect("hex");
        let block = decode_block(&wire, |v, _| v == 1, false).expect("a chain block");
        for bytes in &block.transactions {
            out.push(Transaction::decode(bytes, &rules).expect("a stored transaction"));
        }
    }
    out
}

// ---- the test handler ------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Error)]
enum TestError {
    #[error("refused")]
    Refused,
    #[error("state: {0}")]
    State(#[from] StateError),
}

impl Rejection for TestError {
    fn code(&self) -> Option<&'static str> {
        match self {
            TestError::Refused => Some("bad_nonce"),
            TestError::State(error) => error.code(),
        }
    }
}

struct Recorder {
    seen: RefCell<Vec<heartwood_crypto::transactions::TransactionId>>,
    refuse_at: Option<usize>,
}

impl TransactionHandlers for Recorder {
    type Error = TestError;

    fn apply(
        &self,
        _ctx: &ApplyContext<'_>,
        _ledger: &mut Ledger,
        transaction: &Transaction<Operation>,
        _block: &mut BlockScope<'_>,
    ) -> Result<(), TestError> {
        let position = self.seen.borrow().len();
        self.seen.borrow_mut().push(transaction.id());
        if Some(position) == self.refuse_at {
            Err(TestError::Refused)
        } else {
            Ok(())
        }
    }
}

fn context<'a>(params: &'a Params, scope: &'a SigningScope) -> ApplyContext<'a> {
    ApplyContext {
        height: 2,
        params,
        scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    }
}

#[test]
fn transactions_are_applied_in_order_each_in_a_scope_of_its_own() {
    let transactions = stored_transactions();
    assert!(transactions.len() >= 4);
    let milestones = milestones();
    let scope = scope();
    let ctx = context(milestones.at(2), &scope);
    let recorder = Recorder {
        seen: RefCell::new(Vec::new()),
        refuse_at: None,
    };
    let mut ledger = Ledger::new();
    ledger.begin_scope(); // the block's scope
    let undos = apply_transactions(
        &recorder,
        &ctx,
        &mut ledger,
        &transactions,
        &mut BlockScope::plain(Pause::Free),
    )
    .unwrap();
    assert_eq!(undos.len(), transactions.len());
    assert!(
        undos.iter().all(|undo| undo.is_empty()),
        "this handler touched nothing"
    );
    let ids: Vec<_> = transactions.iter().map(Transaction::id).collect();
    assert_eq!(*recorder.seen.borrow(), ids);
    // All the transactions' scopes are closed; the block's is still open.
    assert!(ledger.end_scope().is_empty());
}

#[test]
fn the_first_refusal_names_its_index_and_later_transactions_are_not_tried() {
    let transactions = stored_transactions();
    let milestones = milestones();
    let scope = scope();
    let ctx = context(milestones.at(2), &scope);
    for refuse_at in [0, 1, transactions.len() - 1] {
        let recorder = Recorder {
            seen: RefCell::new(Vec::new()),
            refuse_at: Some(refuse_at),
        };
        let mut ledger = Ledger::new();
        ledger.begin_scope();
        let error = apply_transactions(
            &recorder,
            &ctx,
            &mut ledger,
            &transactions,
            &mut BlockScope::plain(Pause::Free),
        )
        .unwrap_err();
        assert_eq!(
            error,
            ApplyError::Transaction {
                index: refuse_at,
                error: TestError::Refused
            }
        );
        assert_eq!(recorder.seen.borrow().len(), refuse_at + 1);
        // The ledger is as it was, and no scope is left open besides the block's.
        assert_eq!(ledger, Ledger::new());
        assert!(ledger.end_scope().is_empty());
    }
}

#[test]
fn an_empty_block_applies_nothing() {
    let milestones = milestones();
    let scope = scope();
    let ctx = context(milestones.at(2), &scope);
    let recorder = Recorder {
        seen: RefCell::new(Vec::new()),
        refuse_at: None,
    };
    let mut ledger = Ledger::new();
    let undos = apply_transactions(
        &recorder,
        &ctx,
        &mut ledger,
        &[],
        &mut BlockScope::plain(Pause::Free),
    )
    .unwrap();
    assert!(undos.is_empty());
    assert!(recorder.seen.borrow().is_empty());
}

// ---- the total fee ------------------------------------------------------------------------------------------

#[test]
fn the_total_fee_is_the_checked_sum_of_the_fees() {
    let transactions = stored_transactions();
    let expected: u128 = transactions.iter().map(|t| t.unsigned().fee).sum();
    assert!(expected > 0);
    assert_eq!(total_fee(&transactions).unwrap(), amount(expected));
    assert_eq!(total_fee(&[]).unwrap(), Amount::ZERO);
}

#[test]
fn a_total_fee_past_128_bits_is_amount_overflow() {
    selftest::run().expect("the verifier's self-test");
    let scope = scope();
    let rules = TxRules::default();
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let sender = Address::from_public_key(&public_key_of(&secret));
    let burn = |nonce: u64, fee: Amount| -> Transaction<Operation> {
        let builder = Builder::new(sender, nonce, fee, &scope, &rules);
        let unsigned = builder
            .burn(amount(20_000_000_000_000_000))
            .expect("a burn");
        builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &secret,
                }],
            )
            .expect("a signed burn")
    };
    let high = amount(u128::MAX / 2 + 1);
    let one = burn(1, high);
    let two = burn(2, high);
    assert_eq!(total_fee(std::slice::from_ref(&one)).unwrap(), high);
    assert_eq!(total_fee(&[one, two]), Err(StateError::AmountOverflow));
}

// ---- the payout --------------------------------------------------------------------------------------------

fn rules() -> EconomicsRules {
    EconomicsRules::new(9_000, vec![(address(0x0d), 500), (address(0x0e), 500)]).unwrap()
}

#[test]
fn the_payout_credits_the_producer_then_each_donation_and_counts_the_reward() {
    let economics = block_economics(
        &rules(),
        address(0x42),
        amount(1_900_000_000_000_000_000),
        &[amount(1_000_001), amount(1_000_001)],
    )
    .unwrap();
    let effects = payout_effects(&economics).unwrap();
    assert_eq!(
        effects.credits,
        vec![
            (address(0x42), amount(1_710_000_000_000_200_002)),
            (address(0x0d), amount(95_000_000_000_000_000)),
            (address(0x0e), amount(95_000_000_000_000_000)),
        ]
    );
    assert_eq!(
        effects.issued,
        amount(1_900_000_000_000_000_000),
        "the full reward"
    );
    assert_eq!(effects.burned, amount(1_800_000));
    assert_eq!(effects.donated, amount(190_000_000_000_000_000));
    // Credits less the fees paid, plus nothing else: the reward less the burned fees.
    let credited: u128 = effects.credits.iter().map(|(_, a)| a.units()).sum();
    assert_eq!(
        credited - economics.total_fee.units(),
        effects.issued.units() - effects.burned.units()
    );
}

#[test]
fn a_credit_of_zero_creates_nothing() {
    // One recipient takes the whole reward and no fee is paid: the producer's payout is 0.
    let economics = block_economics(
        &EconomicsRules::new(9_000, vec![(address(1), 10_000), (address(2), 0)]).unwrap(),
        address(9),
        amount(2_000),
        &[],
    )
    .unwrap();
    let effects = payout_effects(&economics).unwrap();
    assert_eq!(effects.credits, vec![(address(1), amount(2_000))]);
    assert_eq!(effects.issued, amount(2_000));
    assert_eq!(effects.donated, amount(2_000));
}

#[test]
fn a_block_is_counted_in_the_producers_production() {
    let economics = block_economics(
        &rules(),
        address(0x42),
        amount(1_900_000_000_000_000_000),
        &[amount(1_000_001), amount(1_000_001)],
    )
    .unwrap();
    let id = BlockId::from_bytes([7; 32]);
    let mut production = Production::default();
    count_block(&mut production, &economics, &id).unwrap();
    assert_eq!(production.produced, 1);
    assert_eq!(production.forged_fees, amount(2_000_002));
    assert_eq!(production.burned_fees, amount(1_800_000));
    assert_eq!(production.forged_rewards, amount(1_900_000_000_000_000_000));
    assert_eq!(production.donations, amount(190_000_000_000_000_000));
    assert_eq!(production.last_block, Some([7; 32]));
    let next = BlockId::from_bytes([8; 32]);
    count_block(&mut production, &economics, &next).unwrap();
    assert_eq!(production.produced, 2);
    assert_eq!(production.forged_fees, amount(4_000_004));
    assert_eq!(production.last_block, Some([8; 32]));
}

#[test]
fn a_counter_that_would_overflow_is_left_as_it_was() {
    let economics = block_economics(&rules(), address(1), amount(1_000), &[amount(10)]).unwrap();
    let id = BlockId::from_bytes([1; 32]);
    let mut production = Production {
        produced: 3,
        forged_fees: amount(5),
        burned_fees: amount(4),
        forged_rewards: Amount::MAX,
        donations: amount(2),
        last_block: Some([9; 32]),
    };
    let before = production.clone();
    assert_eq!(
        count_block(&mut production, &economics, &id),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(production, before);
    production.forged_rewards = Amount::ZERO;
    production.produced = u32::MAX;
    assert!(matches!(
        count_block(&mut production, &economics, &id),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(production.produced, u32::MAX);
    assert_eq!(production.forged_fees, amount(5));
}
