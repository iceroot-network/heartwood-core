//! The tokens of the asset vectors: which pieces of production code, and of the stored sets, exist.
//!
//! A record that needs a token that is off is NOT RUNNABLE: the runner names the token and gives
//! the record to no code, so an unbuilt function is never called. [`AC_HAVE`] lists the tokens that
//! are on. A token cannot drift by hand: `tests/ac_vectors_table.rs` holds each one to its tie
//! ([`Tie`]). A token tied to source files is on exactly when none of them is in the register of
//! unbuilt files (`STUB_FILES` of `tools/check-stubs.sh`), so the change that builds the last file
//! of a token and takes it out of the register fails that test until the token is added here.
//!
//! The tokens a record needs are derived from its input alone: its operation, and for a rule record
//! the kinds of the transactions it and its setup's blocks hold.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::kinds_of;

/// The tokens that are on.
pub const AC_HAVE: &[&str] = &[
    "codec",
    "signed-records",
    "state-assets",
    "escrow-state",
    "ledger-sections",
    "settlement",
    "ctx",
    "key-pool",
    "rules-assets",
    "rules-timelock",
    "rules-htlc",
    "authorization",
    "rules-swap",
    "lockstep-assets",
];

/// What decides whether a token is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tie {
    /// Source files: on exactly when none is in `STUB_FILES` of `tools/check-stubs.sh`.
    Built(&'static [&'static str]),
    /// A path of the tree: on exactly when it exists.
    InTree(&'static str),
    /// Stated by the change that delivers it; the test lists these tokens by name.
    Stated,
}

/// One token.
#[derive(Debug, Clone, Copy)]
pub struct Token {
    /// The name the reports print.
    pub name: &'static str,
    /// What the token stands for.
    pub stands_for: &'static str,
    /// What decides whether it is on.
    pub tie: Tie,
}

/// Every token.
pub const TOKENS: &[Token] = &[
    Token {
        name: "codec",
        stands_for: "the body codecs, fields, ids, fee units and loader keys",
        tie: Tie::Built(&[
            "packages/crypto/src/assets/bodies.rs",
            "packages/crypto/src/assets/fees.rs",
            "packages/crypto/src/assets/fields.rs",
            "packages/crypto/src/assets/hash_locks.rs",
            "packages/crypto/src/assets/id.rs",
            "packages/crypto/src/assets/swap.rs",
            "packages/crypto/src/assets/time_locks.rs",
            "packages/crypto/src/managers/seedbed.rs",
        ]),
    },
    Token {
        name: "state-assets",
        stands_for: "the asset records, the registry, the authorities and their undo in the state",
        tie: Tie::Built(&[
            "packages/state/src/assets/authority.rs",
            "packages/state/src/assets/record.rs",
            "packages/state/src/assets/registry.rs",
            "packages/state/src/migrations/ac1_asset_record.rs",
            "packages/state/src/undo/assets.rs",
        ]),
    },
    Token {
        name: "rules-assets",
        stands_for: "the rules of the asset operations, and the asset rule of TRANSFER and BURN",
        tie: Tie::Built(&[
            "packages/transactions/src/handlers/assets/authority.rs",
            "packages/transactions/src/handlers/assets/create.rs",
            "packages/transactions/src/handlers/assets/exit.rs",
            "packages/transactions/src/handlers/assets/metadata.rs",
        ]),
    },
    Token {
        name: "ctx",
        stands_for: "the block processor fills the slot and the finalized height of the context",
        tie: Tie::Stated,
    },
    Token {
        name: "ledger-sections",
        stands_for: "the state crate gives the section hashes of a ledger outside a whole state (`digest::ledger_sections`)",
        tie: Tie::Stated,
    },
    Token {
        name: "settlement",
        stands_for: "the fee settlement of a block whose producer is not a validator",
        tie: Tie::Stated,
    },
    Token {
        name: "escrow-state",
        stands_for: "the escrow and its undo in the state",
        tie: Tie::Built(&[
            "packages/state/src/escrow.rs",
            "packages/state/src/migrations/ac2_escrow.rs",
            "packages/state/src/undo/escrow.rs",
        ]),
    },
    Token {
        name: "rules-timelock",
        stands_for: "the rules of the time-locked transfer and its claim",
        tie: Tie::Built(&["packages/transactions/src/handlers/escrow/time_lock.rs"]),
    },
    Token {
        name: "rules-htlc",
        stands_for: "the rules of the hash time-locked operations",
        tie: Tie::Built(&["packages/transactions/src/handlers/escrow/htlc.rs"]),
    },
    Token {
        name: "authorization",
        stands_for: "the check of an authorization embedded in a body",
        tie: Tie::Built(&["packages/transactions/src/handlers/authorization.rs"]),
    },
    Token {
        name: "rules-swap",
        stands_for: "the rules of the swap, its undo, and a swap built from its parts",
        tie: Tie::Built(&[
            "packages/state/src/undo/swap.rs",
            "packages/transactions/src/handlers/swap.rs",
        ]),
    },
    Token {
        name: "signed-records",
        stands_for: "the twins of the rule records with signatures the node can verify",
        tie: Tie::InTree("vectors/ac-signed/manifest.json"),
    },
    Token {
        name: "key-pool",
        stands_for: "both ends of the key pool between the harness and the model's driver",
        tie: Tie::Stated,
    },
    Token {
        name: "lockstep-assets",
        stands_for: "the lockstep producer places the model's asset transactions in its blocks",
        tie: Tie::Stated,
    },
    Token {
        name: "prev-release",
        stands_for: "the commit of the previous release, named for the gate run",
        tie: Tie::Stated,
    },
    Token {
        name: "sdk-docs",
        stands_for: "the readers of the metadata document and of the verified-asset list",
        tie: Tie::Stated,
    },
    Token {
        name: "sdk-offer-file",
        stands_for: "the offer file's form and its reader",
        tie: Tie::Stated,
    },
];

/// Whether the token `name` is on.
pub fn on(name: &str) -> bool {
    AC_HAVE.contains(&name)
}

/// The tokens the rule of a transaction kind needs, besides those every rule record needs.
fn of_kind(kind: &str) -> &'static [&'static str] {
    match kind {
        "time_lock_transfer" | "time_lock_claim" => &["escrow-state", "rules-timelock"],
        // The hash locks stand on the time locks (the feature's own dependency).
        "htlc_lock" | "htlc_claim" | "htlc_refund" => {
            &["escrow-state", "rules-timelock", "rules-htlc"]
        }
        "swap" => &["authorization", "rules-swap"],
        _ => &[],
    }
}

/// The tokens the record `record` of `class` needs, from its input alone.
pub fn needed(
    class: &str,
    record: &Value,
    setups: &BTreeMap<String, Value>,
) -> BTreeSet<&'static str> {
    // The asset rule of TRANSFER and BURN is in the decoder (the lift is built): the bodies, whole
    // transactions and floors of the two judge like every other record, and need the codec alone.
    match (class, record["op"].as_str().unwrap_or_default()) {
        (_, "apply" | "replay") => {
            // The state of every rule record has the asset section, its transactions carry
            // signatures (the stored stand-ins cannot be verified, their signed twins can), its
            // block is settled and its answer is a digest of the ledger.
            let mut tokens = BTreeSet::from([
                "signed-records",
                "state-assets",
                "rules-assets",
                "settlement",
                "ledger-sections",
            ]);
            for kind in kinds_of(record, setups) {
                tokens.extend(of_kind(kind));
            }
            tokens
        }
        ("ac-swap", _) => BTreeSet::from(["sdk-offer-file"]),
        ("ac-docs", _) => BTreeSet::from(["sdk-docs"]),
        // The length of a swap with given signature counts is that of a swap built from its parts.
        (_, "fee.swap") => BTreeSet::from(["codec", "rules-swap"]),
        _ => BTreeSet::from(["codec"]),
    }
}

/// The tokens the record needs that are off, in name order.
pub fn missing(class: &str, record: &Value, setups: &BTreeMap<String, Value>) -> Vec<&'static str> {
    (needed(class, record, setups).into_iter())
        .filter(|token| !on(token))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_token_has_one_entry_and_the_tokens_that_are_on_are_entries() {
        let names: BTreeSet<&str> = TOKENS.iter().map(|token| token.name).collect();
        assert_eq!(names.len(), TOKENS.len());
        for name in AC_HAVE {
            assert!(names.contains(name), "{name} is on and is no token");
        }
    }

    #[test]
    fn a_rule_record_needs_the_tokens_of_every_kind_it_and_its_setup_hold() {
        let setups = BTreeMap::from([(
            "S".to_owned(),
            serde_json::json!({"steps": [
                {"fund": {"account": "a", "amount": "1"}},
                {"block": {"height": 5, "txs": [{"kind": "htlc_lock"}]}},
            ]}),
        )]);
        let record = serde_json::json!({
            "op": "apply",
            "input": {"setup": "S", "transaction": {"kind": "transfer"}},
        });
        let tokens = needed("ac-rules", &record, &setups);
        for token in [
            "signed-records",
            "state-assets",
            "rules-assets",
            "rules-htlc",
        ] {
            assert!(tokens.contains(token), "{token}");
        }
        assert!(!tokens.contains("rules-swap") && !tokens.contains("codec"));
        let decode = serde_json::json!({"op": "id.asset", "input": {}});
        assert!(missing("ac-ids", &decode, &setups).is_empty());
    }
}
