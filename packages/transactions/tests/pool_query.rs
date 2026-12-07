//! The pool-entry functions against the driver: the decoder's rules read from a milestone, the
//! stages without signatures leaving the state the full driver leaves, and the two stages that
//! verify signatures. Transactions are made with the builders and signed honestly; the one
//! negative case is a signature by a valid key the account does not hold.

use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole, SigningContext,
    SigningScope,
};
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::finality::stall::Pause;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::transaction::{apply_transaction, fee_floor};
use heartwood_transactions::pool_query::{
    SignatureStage, apply_unsigned, balance_rows, changes_keys, claim_holder, confirmed_nonce,
    judge_unsigned, recipients, tx_rules, verify_signatures,
};

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 9000, "multisig.maxKeys": 3,
     "vote": {"minEntries": 2, "maxEntries": 7, "maxBasisPointsPerValidator": 5000,
              "maxContentBytes": 300},
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "keyRotate": 99}, "burn.minimumAmount": "20000000000000000"}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn secret() -> AnySecretKey {
    selftest::run().expect("the verifier's self-test");
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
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

#[test]
fn the_decoder_rules_are_the_milestones() {
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("milestones");
    let rules = tx_rules(milestones.at(5));
    assert_eq!(rules.listed_formats, vec![1]);
    assert_eq!(rules.max_transaction_bytes, 9_000);
    assert_eq!(rules.max_witness_entries, 3);
    assert!(!rules.in_genesis);
    assert_eq!(
        (
            rules.votes.min_entries,
            rules.votes.max_entries,
            rules.votes.max_basis_points,
            rules.votes.max_content_bytes
        ),
        (2, 7, 5_000, 300)
    );
}

#[test]
fn the_stages_without_signatures_leave_the_state_the_driver_leaves() {
    let milestones = Milestones::load(MILESTONES, Hrp::Tice).expect("milestones");
    let params: &Params = milestones.at(5);
    let scope = scope();
    let ctx = ApplyContext {
        height: 5,
        params,
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let (account, fresh, sink) = (secret(), secret(), Address::from_bytes([0xee; 32]));
    let address = Address::from_public_key(&public_key_of(&account));
    let rules = TxRules::default();
    let mut ledger = Ledger::new();
    ledger
        .credit(
            address,
            AssetId::ROOT,
            Amount::new(1_000_000_000_000_000_000),
        )
        .expect("credit");
    let make = |nonce: u64, signer: &AnySecretKey, body: &dyn Fn(&Builder<'_>) -> _| {
        let sign = |fee: u128| {
            let builder = Builder::new(address, nonce, Amount::new(fee), &scope, &rules);
            builder
                .sign(
                    &body(&builder),
                    &[MemberKey {
                        member: 0,
                        secret: signer,
                    }],
                )
                .expect("signed")
        };
        sign(fee_floor(&ctx, &sign(0)).expect("a floor"))
    };
    let first: Transaction<Operation> = make(1, &account, &|b| {
        b.transfer(&[(sink, Amount::new(7))]).expect("a transfer")
    });
    let rotation: Transaction<Operation> = make(2, &account, &|b| {
        b.key_rotate(
            RotateTarget::Account,
            b.prove(KeyRole::Account, &fresh).expect("proof"),
        )
        .expect("a rotation")
    });
    let after_rotation: Transaction<Operation> = make(3, &fresh, &|b| {
        b.transfer(&[(sink, Amount::new(9))]).expect("a transfer")
    });
    assert!(changes_keys(&rotation.unsigned().operation));
    assert!(!changes_keys(&first.unsigned().operation));
    assert_eq!(claim_holder(&first.unsigned().operation), None);
    assert_eq!(recipients(&first.unsigned().operation), vec![[0xee; 32]]);

    let mut driven = ledger.clone();
    for transaction in [&first, &rotation, &after_rotation] {
        // The transaction passes the stages without signatures and the two that verify them on the
        // state it is judged in, and both ways of applying it leave the same ledger.
        judge_unsigned(&ctx, &ledger, transaction).expect("judged");
        verify_signatures(&ctx, &ledger, transaction).expect("signatures");
        apply_unsigned(&ctx, &mut ledger, transaction).expect("applied without signatures");
        apply_transaction(&ctx, &mut driven, transaction, Pause::Free)
            .expect("applied by the driver");
        assert_eq!(ledger, driven);
    }
    assert_eq!(confirmed_nonce(&ledger, address.as_bytes()), 3);
    assert_eq!(confirmed_nonce(&ledger, &[0x11; 32]), 0);

    // The old key no longer satisfies the account: the witness stage says so, and the stages
    // without signatures do not.
    let stale = make(4, &account, &|b| {
        b.transfer(&[(sink, Amount::new(1))]).expect("a transfer")
    });
    judge_unsigned(&ctx, &ledger, &stale).expect("judged without signatures");
    let failure = verify_signatures(&ctx, &ledger, &stale).expect_err("not the account's key");
    assert_eq!(failure.stage, SignatureStage::Witness);
    assert_eq!(failure.error.code(), Some("bad_signature"));
}

#[test]
fn the_balance_rows_of_an_account_are_the_assets_it_holds() {
    let mut ledger = Ledger::new();
    let holder = Address::from_bytes([0x31; 32]);
    assert_eq!(balance_rows(&ledger, holder.as_bytes()), 0);
    ledger
        .credit(holder, AssetId::ROOT, Amount::new(5))
        .expect("a credit");
    assert_eq!(balance_rows(&ledger, holder.as_bytes()), 1);
    let other = AssetId::from_bytes([0x44; 32]);
    ledger.activate_assets(1).expect("the asset layer");
    ledger
        .register_native(AssetRecord::native(
            other,
            AssetName::parse(b"A").expect("a name"),
            AssetSymbol::parse(b"A").expect("a symbol"),
            Decimals::new(0).expect("decimals"),
            holder,
        ))
        .expect("a registered asset");
    ledger
        .credit(holder, other, Amount::new(7))
        .expect("a credit of another asset");
    assert_eq!(balance_rows(&ledger, holder.as_bytes()), 2);
    // Another account is counted by its own rows.
    assert_eq!(balance_rows(&ledger, &[0x32; 32]), 0);
}
