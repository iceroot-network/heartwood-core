//! The builders of the asset operations (`docs/spec/assets.md` sections 4 and 5): each writes the
//! bytes of a stored body of its kind (`ac-bodies` `body.encode`), a transaction made by it decodes
//! back to the same bytes under rules with `seedbed.assets` on, and under rules with it off a
//! transfer or a burn of another asset is refused by the body reader (`asset_not_accepted`) and the
//! seven operations by the decoder (`reserved_type`). Only legal values are built; the keys are test
//! keys and every signature is honest.

use std::path::PathBuf;

use heartwood_crypto::assets::fields::last_slot;
use heartwood_crypto::assets::{EscrowId, MetadataRef, MetadataUri, SwapOffer, TimeLockBounds};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::{Transaction, TxRules, UnsignedTransaction, Witness};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySignature, AssetId, ChainIdentity, Hrp, SchemeId,
    SigningContext, hex,
};
use serde_json::Value;

fn records() -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "ac",
        "ac-bodies.jsonl",
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path)
        .expect("the vector file")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] == "body.encode")
        .collect()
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

fn on() -> TxRules {
    TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: last_slot(8),
        }),
        ..TxRules::default()
    }
}

fn bytes32(text: &Value) -> [u8; 32] {
    *address(text).as_bytes()
}

/// The witness a stored offer holds: its entries as the model wrote them (stand-in signatures, which
/// the body reader does not check).
fn stored_witness(entries: &Value) -> Vec<Witness> {
    entries
        .as_array()
        .expect("a witness")
        .iter()
        .map(|entry| {
            let key = hex::decode(entry["key_hex"].as_str().expect("hex")).expect("hex");
            let signature =
                hex::decode(entry["signature_hex"].as_str().expect("hex")).expect("hex");
            Witness {
                scheme: SchemeId::MlDsa65,
                member: u8::try_from(entry["member"].as_u64().expect("member")).expect("u8"),
                public_key: (!key.is_empty())
                    .then(|| AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).expect("a key")),
                signature: AnySignature::from_bytes(SchemeId::MlDsa65, &signature)
                    .expect("a signature"),
            }
        })
        .collect()
}

fn address(text: &Value) -> Address {
    let bytes: [u8; 32] = hex::decode(text.as_str().expect("hex"))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    Address::from_bytes(bytes)
}

fn asset(text: &Value) -> AssetId {
    AssetId::from_bytes(*address(text).as_bytes())
}

fn amount(text: &Value) -> u128 {
    text.as_str().expect("text").parse().expect("u128")
}

fn metadata(value: &Value) -> Option<MetadataRef> {
    if value.is_null() {
        return None;
    }
    let uri = hex::decode(value["uri_hex"].as_str().expect("hex")).expect("hex");
    let hash: [u8; 32] = hex::decode(value["content_hash"].as_str().expect("hex"))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    Some(MetadataRef {
        uri: MetadataUri::parse(&uri).expect("a URI"),
        content_hash: hash,
    })
}

/// The operation a builder makes of the record's body.
fn built(builder: &Builder<'_>, record: &Value) -> UnsignedTransaction<Operation> {
    let body = &record["input"]["body"];
    let made = match record["input"]["kind"].as_str().expect("a kind") {
        "asset_create" => {
            let list: Vec<(Address, u128)> = body["distribution"]
                .as_array()
                .expect("a list")
                .iter()
                .map(|entry| (address(&entry["recipient"]), amount(&entry["amount"])))
                .collect();
            let text = |key: &str| {
                String::from_utf8(hex::decode(body[key].as_str().expect("hex")).expect("hex"))
                    .expect("text")
            };
            builder.asset_create(
                &text("name_hex"),
                &text("symbol_hex"),
                u8::try_from(body["decimals"].as_u64().expect("decimals")).expect("u8"),
                amount(&body["supply"]),
                metadata(&body["metadata"]),
                &list,
            )
        }
        "asset_metadata_update" => {
            builder.asset_metadata_update(asset(&body["asset"]), metadata(&body["metadata"]))
        }
        "authority_propose" => {
            builder.authority_propose(asset(&body["asset"]), address(&body["holder"]))
        }
        "authority_accept" => builder.authority_accept(asset(&body["asset"])),
        "authority_cancel" => builder.authority_cancel(asset(&body["asset"])),
        "authority_renounce" => builder.authority_renounce(asset(&body["asset"])),
        "asset_exit" => builder.asset_exit(asset(&body["asset"]), amount(&body["amount"])),
        "transfer" => {
            let items: Vec<(Address, Amount)> = body["items"]
                .as_array()
                .expect("items")
                .iter()
                .map(|item| {
                    (
                        address(&item["recipient"]),
                        Amount::new(amount(&item["amount"])),
                    )
                })
                .collect();
            builder.transfer_asset(asset(&body["asset"]), &items)
        }
        "burn" => builder.burn_asset(asset(&body["asset"]), Amount::new(amount(&body["amount"]))),
        "time_lock_transfer" => {
            let entries: Vec<(Address, u128, u32)> = body["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .map(|entry| {
                    (
                        address(&entry["recipient"]),
                        amount(&entry["amount"]),
                        u32::try_from(entry["unlock_slot"].as_u64().expect("slot")).expect("u32"),
                    )
                })
                .collect();
            builder.time_lock_transfer(asset(&body["asset"]), &entries)
        }
        "time_lock_claim" => {
            let ids: Vec<EscrowId> = body["ids"]
                .as_array()
                .expect("ids")
                .iter()
                .map(|id| EscrowId::from_bytes(bytes32(id)))
                .collect();
            builder.time_lock_claim(asset(&body["asset"]), &ids)
        }
        "htlc_lock" => builder.htlc_lock(
            asset(&body["asset"]),
            address(&body["recipient"]),
            amount(&body["amount"]),
            bytes32(&body["hash_lock"]),
            u32::try_from(body["expiry_height"].as_u64().expect("height")).expect("u32"),
        ),
        "htlc_claim" => builder.htlc_claim(
            asset(&body["asset"]),
            EscrowId::from_bytes(bytes32(&body["escrow_id"])),
            bytes32(&body["secret"]),
        ),
        "htlc_refund" => builder.htlc_refund(
            asset(&body["asset"]),
            EscrowId::from_bytes(bytes32(&body["escrow_id"])),
        ),
        "swap" => {
            let offer = &body["offer"];
            let terms = SwapOffer::new(
                address(&offer["maker"]),
                asset(&offer["give_asset"]),
                amount(&offer["give_amount"]),
                asset(&offer["want_asset"]),
                amount(&offer["want_amount"]),
                u32::try_from(offer["expiry_height"].as_u64().expect("height")).expect("u32"),
                offer["maker_nonce"].as_u64().expect("nonce"),
            )
            .expect("an offer");
            builder.swap(terms, stored_witness(&offer["witness"]))
        }
        other => panic!("{other}"),
    };
    made.unwrap_or_else(|error| panic!("{}: {error}", record["id"]))
}

const KINDS: [&str; 15] = [
    "asset_create",
    "asset_metadata_update",
    "authority_propose",
    "authority_accept",
    "authority_cancel",
    "authority_renounce",
    "asset_exit",
    "transfer",
    "burn",
    "time_lock_transfer",
    "time_lock_claim",
    "htlc_lock",
    "htlc_claim",
    "htlc_refund",
    "swap",
];

/// The seven operations of the asset layer that the switch `seedbed.assets` alone takes.
const ASSET_SWITCH: [&str; 7] = [
    "asset_create",
    "asset_metadata_update",
    "authority_propose",
    "authority_accept",
    "authority_cancel",
    "authority_renounce",
    "asset_exit",
];

#[test]
fn every_builder_writes_the_bytes_of_the_stored_bodies_of_its_kind() {
    let (scope, rules) = (scope(), on());
    let builder = Builder::new(
        Address::from_bytes([9; 32]),
        1,
        Amount::new(0),
        &scope,
        &rules,
    );
    let mut compared = 0;
    let mut kinds = std::collections::BTreeSet::new();
    for record in records() {
        let kind = record["input"]["kind"].as_str().expect("a kind").to_owned();
        if !KINDS.contains(&kind.as_str()) {
            continue;
        }
        let unsigned = built(&builder, &record);
        let bytes = unsigned.operation.to_bytes().expect("written");
        assert_eq!(
            hex::encode(&bytes),
            record["output"]["hex"].as_str().expect("hex"),
            "{}",
            record["id"]
        );
        kinds.insert(kind);
        compared += 1;
    }
    assert_eq!(kinds.len(), KINDS.len(), "a kind has no stored body");
    println!("builder bodies compared {compared}");
    assert!(compared >= 20);
}

fn secret() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

#[test]
fn a_transaction_of_each_builder_decodes_back_under_rules_with_assets_on() {
    let (scope, rules) = (scope(), on());
    let key = secret();
    let sender = Address::from_public_key(&public_key_of(&key));
    let builder = Builder::new(sender, 1, Amount::new(1_000), &scope, &rules);
    let mut made = 0;
    let mut seen = std::collections::BTreeSet::new();
    for record in records() {
        let kind = record["input"]["kind"].as_str().expect("a kind").to_owned();
        if !KINDS.contains(&kind.as_str()) || !seen.insert(kind) {
            continue;
        }
        let unsigned = built(&builder, &record);
        let tx = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &key,
                }],
            )
            .unwrap_or_else(|error| panic!("{}: {error}", record["id"]));
        let again = Transaction::<Operation>::decode(tx.bytes(), &rules).expect("decodes");
        assert_eq!(again, tx, "{}", record["id"]);
        made += 1;
    }
    assert_eq!(made, KINDS.len());
}

#[test]
fn under_rules_with_assets_off_another_asset_and_the_seven_operations_are_refused() {
    let (scope, off) = (scope(), TxRules::default());
    let key = secret();
    let sender = Address::from_public_key(&public_key_of(&key));
    let builder = Builder::new(sender, 1, Amount::new(1_000), &scope, &off);
    let on_rules = on();
    let wide = Builder::new(sender, 1, Amount::new(1_000), &scope, &on_rules);
    let mut seen = std::collections::BTreeSet::new();
    for record in records() {
        let kind = record["input"]["kind"].as_str().expect("a kind").to_owned();
        if !KINDS.contains(&kind.as_str()) || !seen.insert(kind.clone()) {
            continue;
        }
        let body = &record["input"]["body"];
        match kind.as_str() {
            "transfer" | "burn" => {
                // Another asset than ROOT: the body reader refuses it before anything is signed.
                let error = if kind == "burn" {
                    builder
                        .burn_asset(asset(&body["asset"]), Amount::new(amount(&body["amount"])))
                        .unwrap_err()
                } else {
                    let items = [(Address::from_bytes([3; 32]), Amount::new(5))];
                    builder
                        .transfer_asset(asset(&body["asset"]), &items)
                        .unwrap_err()
                };
                assert_eq!(error.code(), Some("asset_not_accepted"), "{kind}");
            }
            kind if ASSET_SWITCH.contains(&kind) => {
                // The body is legal, the decoder does not take the type: it is reserved.
                let unsigned = built(&wide, &record);
                let error = builder
                    .sign(
                        &unsigned,
                        &[MemberKey {
                            member: 0,
                            secret: &key,
                        }],
                    )
                    .unwrap_err();
                assert_eq!(error.code(), Some("reserved_type"), "{kind}");
            }
            _ => {}
        }
    }
    // ROOT is accepted whatever the switch says.
    let root = builder.transfer_asset(
        AssetId::ROOT,
        &[(Address::from_bytes([3; 32]), Amount::new(5))],
    );
    assert!(root.is_ok());
}

#[test]
fn an_offer_signed_by_the_builder_verifies_under_the_makers_key_and_no_other() {
    use heartwood_crypto::assets::Swap;
    use heartwood_crypto::transactions::{Authentication, VerifyError, verify_offer_witness};
    use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};

    selftest::run().expect("the verifier's self-test");
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let (scope, rules) = (scope(), on());
    let (maker, other) = (secret(), secret());
    let maker_address = Address::from_public_key(&public_key_of(&maker));
    let taker = Builder::new(
        Address::from_bytes([4; 32]),
        1,
        Amount::new(0),
        &scope,
        &rules,
    );
    let offer = SwapOffer::new(
        maker_address,
        AssetId::from_bytes([7; 32]),
        5,
        AssetId::ROOT,
        7,
        400,
        3,
    )
    .expect("an offer");
    let witness = taker
        .sign_offer(
            &offer,
            &[MemberKey {
                member: 0,
                secret: &maker,
            }],
            true,
        )
        .expect("signed");
    // The maker's account has no keys on chain: the first entry carries the key (nonce 1 case).
    assert!(witness[0].public_key.is_some());
    let swap = Swap::new(offer, witness, 5).expect("a swap body");
    let record = Authentication::Key(public_key_of(&maker));
    assert_eq!(
        verify_offer_witness(&swap, &record, &scope, &policy),
        Ok(())
    );
    let wrong = Authentication::Key(public_key_of(&other));
    assert_eq!(
        verify_offer_witness(&swap, &wrong, &scope, &policy),
        Err(VerifyError::BadSignature { member: 0 })
    );
    let second = Authentication::KeyAndSecond {
        account: public_key_of(&maker),
        second: public_key_of(&other),
    };
    assert_eq!(
        verify_offer_witness(&swap, &second, &scope, &policy),
        Err(VerifyError::WitnessMembers)
    );
}
