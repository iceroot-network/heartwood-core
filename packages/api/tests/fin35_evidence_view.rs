//! How the API shows an `EVIDENCE` and a withheld block (`api.md` sections 2, 5 and 6.2): one
//! `EVIDENCE` operation on the accused validator's account with no amount, the view form of the
//! object with the contradiction's name, and the credits of a withheld block read from its own
//! economic-results hash (the fees only). The object is a legal double sign: two headers of one
//! producer for one slot, from plain field values, each signed once by the production signer.

use heartwood_api::facts::Facts;
use heartwood_api::render::{credits, operations_with};
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, EconomicResults, HEADER_VERSION_1, economics_hash, header_id,
};
use heartwood_crypto::transactions::TxRules;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::json::to_view_body_with;
use heartwood_crypto::{Milestones, Params};
use heartwood_database::records::BlockRow;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope, SigningTag, sign,
};
use heartwood_state::finality::contradiction_name;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};

fn header(producer: [u8; 32], content: u8) -> BlockHeader {
    BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: 43,
        height: 6,
        previous_block: [0x11; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [content; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        producer,
        max_height_previously_forged: 5,
        max_height_prevoted: 1,
        validator_set_hash: [0x33; 32],
    }
}

#[test]
fn the_block_shows_one_evidence_operation_on_the_accused() {
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let accused = [0x42; 32];
    let signed = |header: &BlockHeader| {
        let id = header_id(header).expect("an id");
        let witness = BlockWitness::Signature(
            sign(&key, &scope.message(SigningTag::Block, id.as_bytes())).expect("a signature"),
        );
        SignedHeader::new(header, &witness).expect("a signed header")
    };
    let object = Evidence::new(signed(&header(accused, 1)), signed(&header(accused, 2)))
        .expect("two headers");
    let rules = TxRules {
        evidence_active: true,
        ..TxRules::default()
    };
    let tx = evidence_transaction(&object.encode(), &rules).expect("an evidence");
    let operations = operations_with(&tx, Hrp::Tice, true, &Facts::none()).expect("operations");
    assert_eq!(operations.len(), 1, "no fee operation: the fee is 0");
    let accused_text = Address::from_bytes(accused).to_text(Hrp::Tice);
    assert_eq!(operations[0]["type"], "EVIDENCE");
    assert_eq!(operations[0]["account"]["address"], accused_text.as_str());
    assert!(operations[0].get("amount").is_none());
    let view = to_view_body_with(&tx.unsigned().operation, Hrp::Tice, contradiction_name);
    assert_eq!(view["object"]["kind"], "DoubleForge");
    assert_eq!(view["object"]["accused"], accused_text.as_str());
    assert_eq!(view["object"]["a"]["height"], 6);
}

/// A withheld block's header hashes the payout of its fees only; the credits the API shows are
/// that payout, and an ordinary block's are the full one.
#[test]
fn a_withheld_block_credits_only_the_fees() {
    let file = r#"{"milestones": [{"height": 1, "activeValidators": 1, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
        "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": {"transfer": 85}, "donations": []}]}"#;
    let milestones = Milestones::load(file, Hrp::Tice).expect("milestones");
    let params: &Params = milestones.at(2);
    let producer = [9u8; 32];
    let row = |forger_payout: u128| BlockRow {
        height: 2,
        id: [1; 32],
        version: 1,
        timestamp: 8,
        previous_block: [2; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 1_000,
        payload_length: 0,
        payload_root: [0; 32],
        witness_root: [0; 32],
        economics_hash: economics_hash(&EconomicResults {
            burned_fees: 0,
            donations: Vec::new(),
            producer,
            forger_payout,
        })
        .expect("a hash"),
        producer,
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
        witness: Vec::new(),
    };
    assert_eq!(
        credits(&row(1_000), params, &[])
            .expect("credits")
            .forger_payout,
        1_000
    );
    assert_eq!(
        credits(&row(0), params, &[])
            .expect("credits")
            .forger_payout,
        0
    );
}
