//! The node's reader of a genesis block's transactions answers a group-3 transaction as the
//! ceremony builder does (`heartwood-crypto`'s `ac_genesis_builder`): `genesis_type_not_allowed`
//! where the height-1 entry sets `seedbed.assets`, `reserved_type` where it does not.
//!
//! The call is the one `state_from_genesis` makes: the transactions' bytes decoded under
//! `tx_rules(params at height 1).for_genesis()`. The bytes are an `ASSET_CREATE` made by the
//! production builder and signed with a test key; no whole genesis block is assembled here, and no
//! byte is altered. The whole-block form exercises genesis validation.

mod common;

use common::{CEREMONY, CHAIN_ID, scope};
use heartwood_blockchain::processor::body::decode_transactions;
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, SigningContext};
use heartwood_transactions::pool_query::tx_rules;

/// The milestone file of a four-seat network by height; with `assets` its first entry sets
/// `seedbed.assets` and the seven surcharges.
fn file(assets: bool) -> String {
    let addon = if assets {
        r#""dynamicFees.addonBytes": {"transfer": 85, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0},
        "seedbed.assets": true,"#
    } else {
        r#""dynamicFees.addonBytes": {"transfer": 85},"#
    };
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": 4, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        {addon} "names.listVersion": 1,
        "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "1700000000000000000",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        common::TIERS[0],
        common::TIERS[1],
        common::TIERS[2],
        common::TIERS[3],
        common::TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

fn milestones(assets: bool) -> Milestones {
    Milestones::load_seedbed(&file(assets), Hrp::Tice, CHAIN_ID).expect("the milestones")
}

/// An `ASSET_CREATE` of a test key, built and signed in the ceremony's scope.
fn creation() -> Vec<u8> {
    let on = milestones(true);
    let rules = heartwood_crypto::transactions::TxRules {
        seedbed: on.at(1).seedbed_features(),
        time_locks: TimeLockBounds::in_force(on.at(1)),
        ..heartwood_crypto::transactions::TxRules::default()
    };
    let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let scope = scope(SigningContext::Ceremony(CEREMONY), [0; 32]);
    let builder = Builder::new(
        Address::from_public_key(&public_key_of(&key)),
        1,
        Amount::new(0),
        &scope,
        &rules,
    );
    let unsigned = builder
        .asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
        .expect("a creation");
    let tx = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &key,
            }],
        )
        .expect("signed");
    tx.bytes().to_vec()
}

#[test]
fn the_nodes_reader_refuses_a_creation_in_a_genesis_block_by_the_switch_of_height_one() {
    let bytes = creation();
    let read = |assets: bool| {
        let milestones = milestones(assets);
        let rules = tx_rules(milestones.at(1)).for_genesis();
        decode_transactions(&[bytes.as_slice()], &rules).map(|_| ())
    };
    assert_eq!(read(true), Err((0, "genesis_type_not_allowed")));
    assert_eq!(read(false), Err((0, "reserved_type")));
}

#[test]
fn the_same_bytes_are_read_as_a_transaction_of_a_block_where_the_switch_is_on() {
    // Above the genesis block the type is active, so the reader takes the creation (the rules
    // judge it later); the genesis refusal is the genesis rules' alone.
    let bytes = creation();
    let milestones = milestones(true);
    let rules = tx_rules(milestones.at(2));
    assert!(decode_transactions(&[bytes.as_slice()], &rules).is_ok());
    let off = self::milestones(false);
    assert_eq!(
        decode_transactions(&[bytes.as_slice()], &tx_rules(off.at(2))).map(|_| ()),
        Err((0, "reserved_type"))
    );
}
