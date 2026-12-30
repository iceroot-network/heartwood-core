//! `EVIDENCE` in the pool (`api.md` section 3) on a chain that enforces finality: one per accused
//! validator (`evidence_pending`), judged by stage 3 with the round and height of the next block and
//! by its witnesses before it is admitted; it takes no sender's share and no room of the pool, is
//! collated first, leaves when a block jails its accused, is taken while the chain is paused and is
//! put back after a restart.
//!
//! Every object is a legal double sign: two headers of one validator for one slot, from plain
//! field values, each signed once by the production signer with the validator's consensus key. The
//! validators' records and the book of the penalties are plain values.

mod common;

use std::sync::OnceLock;

use common::{Actor, Enforced, ONE_ROOT, TempDir, World, entry, pool_in, post, post_from, reason};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, BlockWitness, HEADER_VERSION_1, header_id};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_pool::{EVIDENCE_CHECK_BUDGET, Options, Pool, PoolCode, Source};
use heartwood_primitives::mldsa::{self, Fault, MlDsaSeed};
use heartwood_primitives::{Address, AnySecretKey, Hrp, Name, SigningTag, sign};
use heartwood_state::finality::penalties::{
    Evidence, PenaltyBook, PenaltyDelta, SignedHeader, penalty, penalty_params,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::milestone_values::round_rules;
use heartwood_state::validators::ValidatorRecord;
use heartwood_transactions::pool_query::tx_rules;

/// The pool's chain, enforcing finality: four seats by slot, an election check every round, a
/// jail of one check and a withheld period of three rounds, the fees of the pool's other tests.
fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| {
        let file = r#"{"milestones": [
    {"height": 1, "activeValidators": 4, "blockTime": 8, "block.headerVersions": [1],
     "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
     "finality.electionCheckRounds": 1, "finality.jailElectionChecks": 1, "finality.withheldRounds": 3,
     "reward.tiers": ["5", "4", "3", "2", "1"], "voteWeight.supplyThresholdBasisPoints": 500,
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "vote": {"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
              "maxContentBytes": 1280},
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
       "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
       "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000}}
]}"#;
        Milestones::load(file, Hrp::Tice).expect("the milestones")
    })
}

/// The tip is at height 10, in round 3; the next block is in round 3 as well.
const ROUND: u32 = 3;

/// A world of the pool's tests on the enforcing chain, with `count` validators registered at height
/// 1 (their consensus secrets answered in account order) and an empty book.
fn enforcing(count: usize) -> (World, Vec<(Address, AnySecretKey)>) {
    let mut world = World::new();
    world.milestones = milestones();
    world.enforced = Some(Enforced {
        book: PenaltyBook::default(),
        opening: PenaltyDelta::default(),
        rounds: round_rules(milestones(), 2).expect("rules by slot"),
        round: ROUND,
    });
    let mut validators = Vec::new();
    for i in 0..count {
        let account = Actor::new();
        let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let name = format!("accused{}", ["a", "b", "c"][i]);
        world
            .ledger
            .insert_validator(ValidatorRecord::registered_at(
                account.address,
                Name::new(&name).expect("a name"),
                public_key_of(&key),
                public_key_of(&node),
                1,
            ))
            .expect("a validator");
        validators.push((account.address, key));
    }
    (world, validators)
}

/// A header of `producer` at `height` in round `round` (`content` stands for its payload).
fn header(producer: &Address, height: u32, round: u32, content: u8) -> BlockHeader {
    BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: (round - 1) * 4 * 8 + 3,
        height,
        previous_block: [0x11; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [content; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        producer: *producer.as_bytes(),
        max_height_previously_forged: height - 1,
        max_height_prevoted: 1,
        validator_set_hash: [0x33; 32],
    }
}

/// A double sign of `validator` at `height` in round `round`, the second header carrying
/// `content`.
fn double_sign(
    world: &World,
    validator: &(Address, AnySecretKey),
    height: u32,
    round: u32,
    content: u8,
) -> Transaction<Operation> {
    let signed = |header: &BlockHeader| {
        let id = header_id(header).expect("an id");
        let message = world.scope.message(SigningTag::Block, id.as_bytes());
        let witness = BlockWitness::Signature(sign(&validator.1, &message).expect("a signature"));
        SignedHeader::new(header, &witness).expect("a signed header")
    };
    let (a, b) = (
        header(&validator.0, height, round, 1),
        header(&validator.0, height, round, content),
    );
    let object = Evidence::new(signed(&a), signed(&b)).expect("two headers");
    evidence_transaction(&object.encode(), &tx_rules(milestones().at(11))).expect("an evidence")
}

fn pool(dir: &TempDir) -> Pool {
    pool_in(dir, |_| {})
}

#[test]
fn one_evidence_per_accused() {
    let (mut world, validators) = enforcing(2);
    let dir = TempDir::new("evidence-one");
    let mut pool = pool(&dir);
    let first = double_sign(&world, &validators[0], 8, 2, 2);
    let second = double_sign(&world, &validators[0], 9, 2, 3);
    let other = double_sign(&world, &validators[1], 8, 2, 2);
    post(&mut pool, &mut world, &first).expect("admitted");
    assert_eq!(
        reason(&post(&mut pool, &mut world, &second)),
        Some("evidence_pending")
    );
    post(&mut pool, &mut world, &other).expect("another accused");
    assert_eq!(pool.size(), 2);
}

#[test]
fn a_jailed_accused_is_refused_with_its_code() {
    let (mut world, validators) = enforcing(1);
    let params = penalty_params(milestones().at(11));
    let mut delta = PenaltyDelta::default();
    delta.record(
        validators[0].0,
        ([1; 32], [2; 32]),
        penalty(ROUND, 10, &params).expect("bounds"),
    );
    world.enforced.as_mut().expect("enforced").book.apply(delta);
    let dir = TempDir::new("evidence-jailed");
    let mut pool = pool(&dir);
    let tx = double_sign(&world, &validators[0], 8, 2, 2);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &tx)),
        Some("evidence_accused_jailed")
    );
}

/// An evidence takes no room of a full pool and no sender's share, and makes no room either.
#[test]
fn evidence_takes_no_sender_share() {
    let (mut world, validators) = enforcing(2);
    let alice = Actor::new();
    world.activate(&alice, 10 * ONE_ROOT);
    let dir = TempDir::new("evidence-room");
    let mut pool = pool_in(&dir, |options: &mut Options| {
        options.max_transactions_in_pool = 1;
        options.max_transactions_per_sender = 1;
    });
    let transfer = world.transfer(&alice, 2, Address::from_bytes([0xee; 32]), 1);
    let transfer_id = post(&mut pool, &mut world, &transfer).expect("the transfer");
    for validator in &validators {
        let tx = double_sign(&world, validator, 8, 2, 2);
        post(&mut pool, &mut world, &tx).expect("admitted");
    }
    assert_eq!(pool.size(), 3);
    assert!(pool.contains(&transfer_id));
}

#[test]
fn evidence_is_collated_first() {
    let (mut world, validators) = enforcing(2);
    let alice = Actor::new();
    world.activate(&alice, 10 * ONE_ROOT);
    let dir = TempDir::new("evidence-first");
    let mut pool = pool(&dir);
    let transfer = world.transfer(&alice, 2, Address::from_bytes([0xee; 32]), 1);
    post(&mut pool, &mut world, &transfer).expect("the transfer");
    let mut evidence: Vec<Transaction<Operation>> = validators
        .iter()
        .map(|validator| double_sign(&world, validator, 8, 2, 2))
        .collect();
    for tx in evidence.iter().rev() {
        post(&mut pool, &mut world, tx).expect("admitted");
    }
    evidence.sort_by_key(|tx| match &tx.unsigned().operation {
        Operation::Evidence(body) => body.accused(),
        _ => [0; 32],
    });
    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collated");
    let expected: Vec<Vec<u8>> = (evidence.iter())
        .map(|tx| tx.bytes().to_vec())
        .chain([transfer.bytes().to_vec()])
        .collect();
    assert_eq!(collated.candidates, expected);
    assert!(collated.removed.is_empty());
}

/// A block jails the accused through another incident: the clean-up on the new tip takes the
/// pooled evidence out.
#[test]
fn evidence_leaves_when_a_block_jails_its_accused() {
    let (mut world, validators) = enforcing(1);
    let dir = TempDir::new("evidence-leaves");
    let mut pool = pool(&dir);
    let tx = double_sign(&world, &validators[0], 8, 2, 2);
    let id = post(&mut pool, &mut world, &tx).expect("admitted");
    let params = penalty_params(milestones().at(11));
    let mut delta = PenaltyDelta::default();
    delta.record(
        validators[0].0,
        ([7; 32], [8; 32]),
        penalty(ROUND, 11, &params).expect("bounds"),
    );
    world.enforced.as_mut().expect("enforced").book.apply(delta);
    world.advance(1);
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("cleaned");
    assert_eq!(changes.removed, [id]);
    assert!(!pool.contains(&id));
}

#[test]
fn evidence_the_verifier_cannot_judge_stays_through_a_clean_up() {
    let (mut world, validators) = enforcing(1);
    let dir = TempDir::new("evidence-unjudged-stays");
    let mut pool = pool(&dir);
    let tx = double_sign(&world, &validators[0], 8, 2, 2);
    let id = post(&mut pool, &mut world, &tx).expect("admitted");
    // The verifier panics on this thread at the next block: the clean-up cannot judge the
    // witnesses, which says nothing against the evidence, so it stays.
    world.advance(1);
    mldsa::inject(Some(Fault::VerifierPanic));
    let cleaned = pool.clean_up(&mut world.pool_ctx());
    mldsa::inject(None);
    let changes = cleaned.expect("cleaned");
    assert!(changes.removed.is_empty(), "{:?}", changes.removed);
    assert!(pool.contains(&id));
    // A verifier that judges again: the evidence is still taken first, and a block that jails its
    // accused takes it out.
    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collated");
    assert_eq!(collated.candidates, [tx.bytes().to_vec()]);
    let params = penalty_params(milestones().at(11));
    let mut delta = PenaltyDelta::default();
    delta.record(
        validators[0].0,
        ([7; 32], [8; 32]),
        penalty(ROUND, 11, &params).expect("bounds"),
    );
    world.enforced.as_mut().expect("enforced").book.apply(delta);
    world.advance(1);
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("cleaned");
    assert_eq!(changes.removed, [id]);
}

#[test]
fn evidence_is_taken_while_paused() {
    let (mut world, validators) = enforcing(1);
    let alice = Actor::new();
    world.activate(&alice, 10 * ONE_ROOT);
    world.pause = Pause::Paused;
    let dir = TempDir::new("evidence-paused");
    let mut pool = pool(&dir);
    let transfer = world.transfer(&alice, 2, Address::from_bytes([0xee; 32]), 1);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &transfer)),
        Some("paused")
    );
    let tx = double_sign(&world, &validators[0], 8, 2, 2);
    post(&mut pool, &mut world, &tx).expect("evidence is on the pause list");
}

#[test]
fn pooled_evidence_survives_a_restart() {
    let (mut world, validators) = enforcing(1);
    let dir = TempDir::new("evidence-restart");
    let tx = double_sign(&world, &validators[0], 8, 2, 2);
    let id = {
        let mut pool = pool(&dir);
        let id = post(&mut pool, &mut world, &tx).expect("admitted");
        assert_eq!(
            pool.add_batch(&[entry(&tx)], &mut world.pool_ctx())
                .expect("a batch")
                .refused[0]
                .refusal
                .reason,
            "already_in_pool"
        );
        id
    };
    let mut pool = pool(&dir);
    assert!(!pool.contains(&id));
    let changes = pool.restore(&mut world.pool_ctx()).expect("restored");
    assert_eq!(changes.added, [id]);
    assert!(pool.contains(&id));
}

/// Evidence whose witnesses do not verify is refused with `evidence_signature` the first time, and
/// again the same way for a repeat that costs no verification.
#[test]
fn a_refused_evidence_is_not_verified_again() {
    let (mut world, validators) = enforcing(2);
    let dir = TempDir::new("evidence-refused-twice");
    let mut pool = pool(&dir);
    // The accused is a registered validator, the headers are signed with another key.
    let forger = (
        validators[0].0,
        AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    );
    let bad = double_sign(&world, &forger, 8, 2, 2);
    assert_eq!(pool.evidence_verifications(), 0);
    let first = post(&mut pool, &mut world, &bad);
    assert_eq!(reason(&first), Some("evidence_signature"));
    assert_eq!(pool.evidence_verifications(), 1);
    let again = post(&mut pool, &mut world, &bad);
    assert_eq!(reason(&again), Some("evidence_signature"));
    assert_eq!(
        first.expect_err("refused").refusal,
        again.expect_err("refused").refusal
    );
    assert_eq!(pool.evidence_verifications(), 1);
    assert_eq!(pool.size(), 0);

    // Another object is verified, and a good one for the same accused is still admitted.
    let other = double_sign(&world, &forger, 9, 2, 3);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &other)),
        Some("evidence_signature")
    );
    assert_eq!(pool.evidence_verifications(), 2);
    let good = double_sign(&world, &validators[0], 8, 2, 2);
    post(&mut pool, &mut world, &good).expect("admitted");
    assert_eq!(pool.evidence_verifications(), 3);
}

/// A peer whose verifications failed at a block has no more of them at it, another peer's and the
/// node's own evidence are verified as ever, and the next block starts the count again.
#[test]
fn a_peer_has_a_budget_of_failed_evidence_verifications_at_each_block() {
    let (mut world, validators) = enforcing(2);
    let dir = TempDir::new("evidence-peer-budget");
    let mut pool = pool(&dir);
    let forger = (
        validators[0].0,
        AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    );
    let peer = |last: u8| Source::Peer(std::net::IpAddr::from([192, 0, 2, last]));
    let budget = EVIDENCE_CHECK_BUDGET as u8;
    let mut first = None;
    for n in 0..budget {
        let bad = double_sign(&world, &forger, 8, 2, 2 + n);
        let refused = post_from(&mut pool, &mut world, peer(1), &bad);
        assert_eq!(reason(&refused), Some("evidence_signature"), "{n}");
        assert_eq!(pool.evidence_verifications(), u64::from(n) + 1);
        first.get_or_insert(bad);
    }
    // Another object of the same peer, or the genuine one, is not verified now.
    let verified = pool.evidence_verifications();
    let good = double_sign(&world, &validators[0], 8, 2, 2);
    for transaction in [double_sign(&world, &forger, 8, 2, 100), good.clone()] {
        let refused =
            post_from(&mut pool, &mut world, peer(1), &transaction).expect_err("over the budget");
        assert_eq!(refused.refusal.code, PoolCode::Retry);
        assert_eq!(refused.refusal.reason, "view_unavailable");
    }
    assert_eq!(pool.evidence_verifications(), verified);
    // A repeat of a refused object is still answered from what the pool kept.
    let repeat = first.expect("a refused object");
    assert_eq!(
        reason(&post_from(&mut pool, &mut world, peer(1), &repeat)),
        Some("evidence_signature")
    );
    assert_eq!(pool.evidence_verifications(), verified);
    // The node's own evidence is not limited, however many fail, and another peer's is judged.
    for n in 0..=budget {
        let bad = double_sign(&world, &forger, 8, 2, 120 + n);
        assert_eq!(
            reason(&post_from(&mut pool, &mut world, Source::Local, &bad)),
            Some("evidence_signature")
        );
    }
    post_from(&mut pool, &mut world, peer(2), &good).expect("another peer's evidence");
    assert_eq!(
        pool.evidence_verifications(),
        verified + u64::from(budget) + 2
    );

    // The next block starts the count again, for evidence against another validator.
    let second = double_sign(&world, &validators[1], 8, 2, 2);
    post_from(&mut pool, &mut world, peer(1), &second).expect_err("over the budget");
    world.advance(1);
    post_from(&mut pool, &mut world, peer(1), &second).expect("a new block");
}

/// One peer's full batch of forged evidence objects, each against a registered validator and each
/// distinct: only the peer's budget of them is verified, the rest are answered `view_unavailable`
/// without a verification, and none is admitted.
#[test]
fn a_peers_batch_of_forged_evidence_costs_at_most_its_budget_of_verifications() {
    let (mut world, validators) = enforcing(2);
    let dir = TempDir::new("evidence-peer-batch");
    let mut pool = pool(&dir);
    let forger = (
        validators[0].0,
        AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    );
    let max = pool.options().max_transactions_per_request;
    let entries: Vec<_> = (0..max)
        .map(|n| entry(&double_sign(&world, &forger, 8, 2, 2 + n as u8)))
        .collect();
    let peer = Source::Peer(std::net::IpAddr::from([198, 51, 100, 9]));
    let result = pool
        .add_batch_from(peer, &entries, &mut world.pool_ctx())
        .expect("a batch");
    assert!(result.accepted.is_empty());
    assert_eq!(result.refused.len(), max);
    let unverified = (result.refused.iter())
        .filter(|refused| refused.refusal.code == PoolCode::Retry)
        .count();
    assert_eq!(unverified, max - EVIDENCE_CHECK_BUDGET);
    assert_eq!(pool.evidence_verifications(), EVIDENCE_CHECK_BUDGET as u64);
    assert!(
        result
            .refused
            .iter()
            .all(|refused| !refused.refusal.attributable)
    );
}

/// The addresses of one IPv6 /64 are one source for the budget, as they are for the rate limiter
/// and the scores: rotating addresses within a /64 buys no further verifications, and another /64
/// has its own.
#[test]
fn the_addresses_of_one_ipv6_64_share_the_budget_of_failed_evidence_verifications() {
    let (mut world, validators) = enforcing(2);
    let dir = TempDir::new("evidence-peer-budget-v6");
    let mut pool = pool(&dir);
    let forger = (
        validators[0].0,
        AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    );
    let v6 = |block: u16, host: u16| {
        Source::Peer(std::net::IpAddr::from([
            0x2001, 0xdb8, 0, block, 0, 0, 0, host,
        ]))
    };
    let budget = EVIDENCE_CHECK_BUDGET as u16;
    // One address of the /64 per failure: the budget is spent by the block as a whole.
    for n in 0..budget {
        let bad = double_sign(&world, &forger, 8, 2, 2 + n as u8);
        let refused = post_from(&mut pool, &mut world, v6(1, n), &bad);
        assert_eq!(reason(&refused), Some("evidence_signature"), "{n}");
    }
    let verified = pool.evidence_verifications();
    let bad = double_sign(&world, &forger, 8, 2, 100);
    let refused = post_from(&mut pool, &mut world, v6(1, 999), &bad).expect_err("over the budget");
    assert_eq!(refused.refusal.code, PoolCode::Retry);
    assert_eq!(refused.refusal.reason, "view_unavailable");
    assert_eq!(pool.evidence_verifications(), verified);
    // Another /64 has a budget of its own.
    let refused = post_from(&mut pool, &mut world, v6(2, 1), &bad);
    assert_eq!(reason(&refused), Some("evidence_signature"));
    assert_eq!(pool.evidence_verifications(), verified + 1);
}
