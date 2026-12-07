//! An `EVIDENCE` posted to the pool (`api.md` section 3) before the verifier's start-up self-test
//! has passed: stage 5 cannot judge its witnesses, so the pool answers `verifier_unavailable` (a
//! retry, counted against no one) and holds nothing. The test runs in its own process, which never
//! runs the self-test.
//!
//! The object is a legal double sign: two headers of one validator for one slot, from plain field
//! values, each signed once by the production signer with the validator's consensus key. The
//! validator's record and the book of the penalties are plain values.

mod common;

use std::sync::OnceLock;

use common::{Enforced, TempDir, World, pool_in, post};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, BlockWitness, HEADER_VERSION_1, header_id};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::public_key_of;
use heartwood_pool::PoolCode;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, Hrp, Name, SigningTag, sign};
use heartwood_state::finality::penalties::{Evidence, PenaltyBook, PenaltyDelta, SignedHeader};
use heartwood_state::milestone_values::round_rules;
use heartwood_state::validators::ValidatorRecord;
use heartwood_transactions::pool_query::tx_rules;

/// The pool's chain, enforcing finality: four seats by slot, an election check every round, a
/// jail of one check and a withheld period of three rounds.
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
     "dynamicFees.addonBytes": {"transfer": 85}}
]}"#;
        Milestones::load(file, Hrp::Tice).expect("the milestones")
    })
}

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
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

#[test]
fn an_unavailable_verifier_admits_no_evidence_and_holds_nothing() {
    let mut world = World::new();
    world.milestones = milestones();
    world.enforced = Some(Enforced {
        book: PenaltyBook::default(),
        opening: PenaltyDelta::default(),
        rounds: round_rules(milestones(), 2).expect("rules by slot"),
        round: 3,
    });
    let (account, key, node) = (secret(), secret(), secret());
    let accused = Address::from_public_key(&public_key_of(&account));
    world
        .ledger
        .insert_validator(ValidatorRecord::registered_at(
            accused,
            Name::new("accused").expect("a name"),
            public_key_of(&key),
            public_key_of(&node),
            1,
        ))
        .expect("a validator");
    let signed = |header: &BlockHeader| {
        let id = header_id(header).expect("an id");
        let message = world.scope.message(SigningTag::Block, id.as_bytes());
        let witness = BlockWitness::Signature(sign(&key, &message).expect("a signature"));
        SignedHeader::new(header, &witness).expect("a signed header")
    };
    let (a, b) = (header(&accused, 8, 2, 1), header(&accused, 8, 2, 2));
    let object = Evidence::new(signed(&a), signed(&b)).expect("two headers");
    let tx = evidence_transaction(&object.encode(), &tx_rules(milestones().at(11)))
        .expect("an evidence");
    let dir = TempDir::new("evidence-unready");
    let mut pool = pool_in(&dir, |_| {});
    let refused = post(&mut pool, &mut world, &tx).expect_err("not admitted");
    assert_eq!(refused.refusal.reason, "verifier_unavailable");
    assert_eq!(refused.refusal.code, PoolCode::Retry);
    assert!(!refused.refusal.attributable, "it counts against no one");
    assert_eq!(pool.size(), 0, "the pool holds nothing");
}
