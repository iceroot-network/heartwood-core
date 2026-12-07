//! The pause list of the stall rule over the thirteen operations of the asset group
//! (`docs/finality.md` section 13, `docs/spec/assets.md` section 2): of the group, only the claim
//! and the refund of a hash time-locked transfer are on the list; the other eleven are refused in
//! a pause.
//!
//! The operations are the stored ones: every `tx.decode` record of `vectors/ac/ac-bodies` whose
//! transaction decodes is read again by the production decoder with every feature switch on (the
//! records' network), and each asset operation is judged by name. Every one of the thirteen kinds
//! must be judged at least once, so that a kind that loses its records fails the test.

use std::collections::BTreeSet;
use std::path::PathBuf;

use heartwood_crypto::assets::{TimeLockBounds, fields::last_slot};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_state::finality::stall::{Pause, PauseKind, pause_kind};
use serde_json::Value;

fn records(class: &str) -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "ac",
        &format!("{class}.jsonl"),
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] == "tx.decode")
        .collect()
}

/// The decoder's rules of the records' network above the genesis block: every switch on, the
/// time-lock bounds of `timeLocks.maxEntries` 256 at a block time of 8, the default limits.
fn every_switch_on() -> TxRules {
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

/// The verdict the specification gives for an asset operation, by its type name.
fn on_the_list(name: &str) -> Option<PauseKind> {
    match name {
        "HTLC_CLAIM" => Some(PauseKind::HtlcClaim),
        "HTLC_REFUND" => Some(PauseKind::HtlcRefund),
        _ => None,
    }
}

#[test]
fn of_the_thirteen_asset_operations_only_the_hash_lock_claim_and_refund_are_on_the_pause_list() {
    let rules = every_switch_on();
    let assets: BTreeSet<&str> = OperationKind::ASSETS
        .into_iter()
        .map(OperationKind::name)
        .collect();
    assert_eq!(assets.len(), 13);
    let mut judged = BTreeSet::new();
    let mut admitted = BTreeSet::new();
    for record in records("ac-bodies") {
        // A record that decodes names its kind; the others answer a refusal code.
        if record["output"].get("kind").is_none() {
            continue;
        }
        let Some(hex) = record["input"].get("hex").and_then(Value::as_str) else {
            continue;
        };
        let bytes = heartwood_primitives::hex::decode(hex).expect("hex");
        let Ok(tx) = Transaction::<Operation>::decode(&bytes, &rules) else {
            continue;
        };
        let operation = &tx.unsigned().operation;
        let kind = operation.kind().name();
        if !assets.contains(kind) {
            continue;
        }
        let want = on_the_list(kind);
        assert_eq!(pause_kind(operation), want, "{}", record["id"]);
        assert_eq!(
            Pause::Paused.allows(operation),
            want.is_some(),
            "{}",
            record["id"]
        );
        assert!(Pause::Free.allows(operation), "{}", record["id"]);
        judged.insert(kind);
        if want.is_some() {
            admitted.insert(kind);
        }
    }
    assert_eq!(
        judged, assets,
        "every asset operation is judged by a record"
    );
    assert_eq!(
        admitted.into_iter().collect::<Vec<_>>(),
        ["HTLC_CLAIM", "HTLC_REFUND"]
    );
}
