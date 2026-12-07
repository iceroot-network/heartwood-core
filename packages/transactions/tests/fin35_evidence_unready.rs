//! The `EVIDENCE` rule (`operations.md` 7.14) before the verifier's start-up self-test has passed:
//! stage 5 (EVR-9) cannot judge the witnesses, so the driver of a block holds nothing against the
//! object (`TxError::Unjudged`, no refusal code) and records nothing. The tests of this file run in
//! their own process, which never runs the self-test.
//!
//! The object is a legal double sign: two headers of version 1 of one producer for one slot, made
//! from plain field values with the production header type and each signed once by the production
//! signer with the producer's consensus key under the chain's block-signing message. The
//! transaction is the production builder's; the validator record is a plain value in the ledger.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::OnceLock;

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, BlockWitness, HEADER_VERSION_1, header_id};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::public_key_of;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling};
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, Name, SigningContext, SigningScope, SigningTag, sign,
};
use heartwood_state::finality::penalties::{
    Evidence, EvidenceScope, PenaltyBook, PenaltyDelta, SignedHeader, penalty_params,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::milestone_values::round_rules;
use heartwood_state::validators::ValidatorRecord;
use heartwood_state::{ApplyContext, BlockScope, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::apply_in_block;
use heartwood_transactions::pool_query::tx_rules;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// A network of four seats by slot that enforces finality, with an election check every round, a
/// jail of one check and a withheld period of three rounds.
fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| {
        let file = r#"{"milestones": [{"height": 1, "activeValidators": 4, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "finality.electionCheckRounds": 1, "finality.jailElectionChecks": 1,
        "finality.withheldRounds": 3,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": {"transfer": 85},
        "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["5", "4", "3", "2", "1"],
        "voteWeight.supplyThresholdBasisPoints": 500, "donations": []}]}"#;
        Milestones::load(file, Hrp::Tice).expect("the milestones")
    })
}

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

/// A header of `producer` at `height` in the first slot of round `round` (`content` stands for the
/// block's payload: two blocks of one slot differ in it).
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
fn an_unavailable_verifier_holds_nothing_against_the_object() {
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let (account, key, node) = (secret(), secret(), secret());
    let accused = Address::from_public_key(&public_key_of(&account));
    let mut ledger = Ledger::new();
    ledger
        .insert_validator(ValidatorRecord::registered_at(
            accused,
            Name::new("accused").unwrap(),
            public_key_of(&key),
            public_key_of(&node),
            1,
        ))
        .unwrap();
    let signed = |header: &BlockHeader| {
        let id = header_id(header).unwrap();
        let message = scope.message(SigningTag::Block, id.as_bytes());
        let witness = BlockWitness::Signature(sign(&key, &message).unwrap());
        SignedHeader::new(header, &witness).unwrap()
    };
    let (a, b) = (header(&accused, 20, 5, 1), header(&accused, 20, 5, 2));
    let object = Evidence::new(signed(&a), signed(&b)).unwrap();
    let params = milestones().at(2);
    let tx = evidence_transaction(&object.encode(), &tx_rules(params)).unwrap();
    let book = PenaltyBook::default();
    let rounds = round_rules(milestones(), 2).expect("rules by slot");
    let ctx = ApplyContext {
        height: 30,
        params,
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let before = ledger.clone();
    let mut delta = PenaltyDelta::default();
    let verdict = {
        let mut block = BlockScope {
            pause: Pause::Free,
            evidence: Some(EvidenceScope {
                base: &book,
                delta: &mut delta,
                round: 6,
                height: 30,
                rounds: &rounds,
                block_time: 8,
                params: penalty_params(params),
            }),
        };
        apply_in_block(&ctx, &mut ledger, &tx, &mut block)
    };
    let error = verdict.expect_err("the verifier does not judge");
    assert!(matches!(error, TxError::Unjudged), "{error:?}");
    assert_eq!(error.code(), None, "no refusal is held against the object");
    assert!(delta.is_empty(), "nothing is recorded");
    assert_eq!(ledger, before, "nothing changes");
}
