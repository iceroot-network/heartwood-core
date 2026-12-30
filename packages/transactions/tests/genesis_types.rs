//! The types the genesis block admits (`genesis.md`, Body): the four of the body groups, every other
//! defined type refused `genesis_type_not_allowed`, a type that is reserved or never defined keeping
//! its own refusal because the registry answers first; and the genesis refusals of the vectors
//! (class `I10`, `genesis_refusal`) that the decoder and the block-level tracker name, which are
//! N-GEN's processor cases for the part that needs no handler.
//!
//! The vector transactions are valid encodings; nothing here is signed or altered.

use heartwood_crypto::transactions::codec::GENESIS_PAIRS;
use heartwood_crypto::transactions::registry::{OperationKind, TypeClass, classify};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::asset::ROOT_GENESIS_SUPPLY;
use heartwood_primitives::{Address, Amount};
use heartwood_state::genesis::GenesisTracker;
use serde_json::Value;

/// The fourteen base operations of `operations.md` section 2, written out from the text.
const REGISTRY: [(u32, u16, &str, bool); 14] = [
    (0, 0, "GENESIS_ISSUE", true),
    (0, 1, "EVIDENCE", false),
    (1, 1, "SECOND_KEY_REGISTER", false),
    (1, 2, "VALIDATOR_REGISTER", true),
    (1, 6, "TRANSFER", false),
    (1, 7, "VALIDATOR_RESIGN", false),
    (2, 0, "BURN", false),
    (2, 2, "VOTE", false),
    (2, 3, "KEY_ROTATE", false),
    (2, 4, "VALIDATOR_UPDATE", false),
    (2, 5, "MULTISIG_REGISTER", true),
    (4, 0, "NAME_REGISTER", true),
    (4, 1, "NAME_CLAIM", false),
    (4, 2, "SHARE_DECLARE", false),
];

/// What the genesis block answers for a type pair, from the text: the registry first (`reserved_type`:
/// 0/1, the thirteen types 3/0 to 3/12, every group of 5 or more; `unknown_type`: any other pair not
/// in the table), then the four admissible types.
fn expected(group: u32, type_id: u16) -> &'static str {
    // EVIDENCE is in the table, but not a type of the genesis block of any network: it answers as a
    // reserved pair there.
    if (group, type_id) == (0, 1) {
        return "reserved_type";
    }
    if let Some((_, _, _, admitted)) = REGISTRY
        .iter()
        .find(|(g, t, _, _)| (*g, *t) == (group, type_id))
    {
        return if *admitted {
            "admitted"
        } else {
            "genesis_type_not_allowed"
        };
    }
    if (group, type_id) == (0, 1) || (group == 3 && type_id <= 12) || group >= 5 {
        "reserved_type"
    } else {
        "unknown_type"
    }
}

/// What the code answers for the same pair: the registry's class, then the decoder's genesis list,
/// then the tracker for a defined type.
fn answered(group: u32, type_id: u16) -> &'static str {
    match classify(group, type_id) {
        TypeClass::Reserved => "reserved_type",
        TypeClass::Unknown => "unknown_type",
        // The decoder's switch for EVIDENCE is off in the genesis block (`TxRules::for_genesis`).
        TypeClass::Active(OperationKind::Evidence) => {
            assert!(!TxRules::default().for_genesis().evidence_active);
            "reserved_type"
        }
        TypeClass::Active(kind) => {
            let in_list = GENESIS_PAIRS.contains(&(group, type_id));
            assert_eq!(in_list, kind.allowed_in_genesis(), "{kind:?}");
            // The first transaction of a block, fee 0, a sender above zero: only the type decides.
            let mut tracker = GenesisTracker::new();
            let result = tracker.admit(
                kind,
                &Address::from_bytes([1; 32]),
                Amount::ZERO,
                &[],
                Amount::ZERO,
            );
            match (in_list, result) {
                (true, Err(error)) => {
                    assert_ne!(error.code(), Some("genesis_type_not_allowed"), "{kind:?}");
                    "admitted"
                }
                (true, Ok(())) => "admitted",
                (false, Err(error)) => {
                    assert_eq!(error.code(), Some("genesis_type_not_allowed"), "{kind:?}");
                    "genesis_type_not_allowed"
                }
                (false, Ok(())) => panic!("{kind:?} is admitted by the tracker"),
            }
        }
    }
}

#[test]
fn the_registry_has_the_fourteen_operations_and_four_are_admitted() {
    let admitted: Vec<&str> = REGISTRY.iter().filter(|r| r.3).map(|r| r.2).collect();
    assert_eq!(admitted.len(), 4);
    for kind in OperationKind::ALL {
        let row = REGISTRY
            .iter()
            .find(|(g, t, _, _)| (*g, *t) == (kind.group(), kind.type_id()))
            .unwrap_or_else(|| panic!("{kind:?} is not in the table of the text"));
        assert_eq!(kind.name(), row.2);
        assert_eq!(kind.allowed_in_genesis(), row.3, "{kind:?}");
    }
    assert_eq!(OperationKind::ALL.len(), REGISTRY.len());
}

#[test]
fn every_type_pair_gets_the_answer_of_the_text() {
    // Every pair of the first eight groups and the first sixteen types, the edges of the reserved
    // ranges (3/12, 3/13, 4/3) and some large values.
    let mut pairs: Vec<(u32, u16)> = (0..8u32)
        .flat_map(|g| (0..16u16).map(move |t| (g, t)))
        .collect();
    pairs.extend([
        (5, 0),
        (9, 65_535),
        (u32::MAX, 0),
        (u32::MAX, u16::MAX),
        (3, 65_535),
    ]);
    let mut counts = std::collections::BTreeMap::new();
    for (group, type_id) in pairs {
        let want = expected(group, type_id);
        assert_eq!(answered(group, type_id), want, "{group}/{type_id}");
        *counts.entry(want).or_insert(0usize) += 1;
    }
    // All four answers occur.
    assert_eq!(counts.len(), 4, "{counts:?}");
    assert_eq!(counts["admitted"], 4);
    assert_eq!(counts["genesis_type_not_allowed"], 9);
}

fn sender_of(transaction: &Transaction<Operation>) -> Address {
    Address::from_bytes(transaction.unsigned().sender)
}

/// The first refusal the decoder (under the genesis rules) and the tracker name for a block of these
/// transactions, in the order of the text: transaction by transaction, decode then admit, and the
/// counts after the last. `None` when neither names one.
fn first_refusal(transactions: &[&str], active_validators: u8) -> Option<String> {
    let rules = TxRules::default().for_genesis();
    let mut tracker = GenesisTracker::new();
    for text in transactions {
        let bytes: Vec<u8> = (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        let transaction = match Transaction::<Operation>::decode(&bytes, &rules) {
            Ok(transaction) => transaction,
            Err(error) => return Some(error.code().to_string()),
        };
        let unsigned = transaction.unsigned();
        let (recipients, issued) = match &unsigned.operation {
            Operation::GenesisIssue(record) => {
                let recipients: Vec<Address> = record
                    .lines
                    .iter()
                    .map(|line| Address::from_bytes(line.recipient))
                    .collect();
                let sum = record
                    .lines
                    .iter()
                    .try_fold(Amount::ZERO, |sum, line| {
                        sum.checked_add(Amount::new(line.amount)).ok()
                    })
                    .expect("a record sum");
                (recipients, sum)
            }
            _ => (Vec::new(), Amount::ZERO),
        };
        if let Err(error) = tracker.admit(
            unsigned.operation.kind(),
            &sender_of(&transaction),
            Amount::new(unsigned.fee),
            &recipients,
            issued,
        ) {
            return error.code().map(str::to_string);
        }
    }
    tracker
        .finish(active_validators, ROOT_GENESIS_SUPPLY)
        .err()
        .and_then(|error| error.code().map(str::to_string))
}

#[test]
fn the_genesis_refusals_of_the_vectors_that_need_no_handler() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/id/I10.jsonl"
    ))
    .expect("the vectors");
    // The refusals of an operation's own rules, which the handlers name (a name that is reserved,
    // a key already in use ...): these records are the battery's.
    let own_rules = [
        "name_reserved",
        "name_banned",
        "name_taken",
        "key_in_use",
        "bad_proof",
    ];
    let (mut judged, mut left) = (0, 0);
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a record");
        if record["op"] != "genesis_refusal" {
            continue;
        }
        let want = record["output"]["refusal"].as_str().expect("a refusal");
        let transactions: Vec<&str> = record["input"]["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .map(|t| t.as_str().expect("hex"))
            .collect();
        let validators = u8::try_from(
            record["input"]["active_validators"]
                .as_u64()
                .expect("count"),
        )
        .expect("a count");
        match first_refusal(&transactions, validators) {
            Some(got) => {
                assert_eq!(got, want, "{}", record["note"]);
                judged += 1;
            }
            None => {
                assert!(own_rules.contains(&want), "{want}: {}", record["note"]);
                left += 1;
            }
        }
    }
    assert!(
        judged >= 8,
        "only {judged} judged ({left} left to the handlers)"
    );
}
