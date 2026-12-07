//! The asset mix of the lockstep producer and the judge of the model on whole chains (L2H,
//! `make l2-batch-ac`).
//!
//! A chain is made headless by the lockstep producer (legal headers, finality from the headers),
//! carrying a mix of transactions that includes the milestone's operations. Each chain is replayed
//! through Heartwood and through the model, and the model's asset digest (the `assets` and
//! `escrow` sections and every non-ROOT balance) must equal Heartwood's at every height. So that a
//! mix whose operations are mostly refused cannot pass, the judge requires on each chain at least
//! [`MIN_APPLIED`] applied operations of every type the milestone adds and at least [`MIN_REFUSED`]
//! refusal of each, and records the counts.
//!
//! This module holds the types each milestone adds, the steering of a mix towards the types it still
//! lacks ([`Mix`]), the per-type judge ([`Tally::shortfalls`]) and the comparison of two digests at one
//! height ([`compare_heights`]). The transactions are descriptions the model builds and signs with the
//! key pool (see [`crate::model::key_pool`]); the producer places the model's bytes in legally
//! assembled blocks, so no builder of the node is needed and nothing is signed here. [`chains`] is the
//! run of the chains: the producer's raw intents with no bytes are supplied by the model when their
//! block is made, the accounts are the pool's own (`p<index>` roles), and the model's verdict, section
//! hashes and balances are compared with the leader's after every block that carried a transaction.

pub mod asset_ops;
pub mod batch;
pub mod chains;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

use crate::ac_vectors::have;
use crate::strategies::assets::{Class, Draw, Gen};

/// The fewest applied operations of each type the milestone adds, on each chain.
pub const MIN_APPLIED: u64 = 5;

/// The fewest refusals of each type the milestone adds, on each chain.
pub const MIN_REFUSED: u64 = 1;

/// The transaction types the milestone `ac` adds, by the names of the vectors.
pub fn types_added(ac: u8) -> &'static [&'static str] {
    match ac {
        1 => asset_ops::TYPES,
        2 => &["time_lock_transfer", "time_lock_claim"],
        3 => &["htlc_lock", "htlc_claim", "htlc_refund"],
        4 => &["swap"],
        _ => &[],
    }
}

/// Every type the milestones 1 to `ac` add.
pub fn types_up_to(ac: u8) -> Vec<&'static str> {
    (1..=ac).flat_map(types_added).copied().collect()
}

/// The tokens a run of the milestone `ac` waits for, in the order of `have::TOKENS`.
pub fn needs(ac: u8) -> Vec<&'static str> {
    let mut tokens = vec![
        "key-pool",
        "state-assets",
        "rules-assets",
        "ledger-sections",
        "settlement",
        "ctx",
        "lockstep-assets",
    ];
    if ac >= 2 {
        tokens.extend(["escrow-state", "rules-timelock"]);
    }
    if ac >= 3 {
        tokens.push("rules-htlc");
    }
    if ac >= 4 {
        tokens.extend(["authorization", "rules-swap"]);
    }
    tokens
}

/// What a run of the milestone `ac` waits for: the tokens that are off (empty: it runs).
pub fn plan(ac: u8) -> Vec<&'static str> {
    needs(ac)
        .into_iter()
        .filter(|token| !have::on(token))
        .collect()
}

/// What one type did on one chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TypeCount {
    /// Applied (accepted by both).
    pub applied: u64,
    /// Refused.
    pub refused: u64,
}

/// The counts per type on one chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally(BTreeMap<String, TypeCount>);

impl Tally {
    /// Count one transaction of `kind`.
    pub fn record(&mut self, kind: &str, accepted: bool) {
        let entry = self.0.entry(kind.to_owned()).or_default();
        if accepted {
            entry.applied += 1;
        } else {
            entry.refused += 1;
        }
    }

    /// The count of `kind`.
    pub fn of(&self, kind: &str) -> TypeCount {
        self.0.get(kind).copied().unwrap_or_default()
    }

    /// What the chain lacks for the milestone `ac`: one text per type under its minimums.
    pub fn shortfalls(&self, ac: u8) -> Vec<String> {
        let mut out = Vec::new();
        for kind in types_up_to(ac) {
            let count = self.of(kind);
            if count.applied < MIN_APPLIED {
                out.push(format!(
                    "{kind}: {} applied, at least {MIN_APPLIED} are required",
                    count.applied
                ));
            }
            if count.refused < MIN_REFUSED {
                out.push(format!(
                    "{kind}: {} refused, at least {MIN_REFUSED} is required",
                    count.refused
                ));
            }
        }
        out
    }

    /// The counts as text, one line per type of the milestone.
    pub fn render(&self, ac: u8) -> String {
        let mut out = String::new();
        for kind in types_up_to(ac) {
            let count = self.of(kind);
            let _ = writeln!(
                out,
                "  {kind:<24} applied {:>4}  refused {:>4}",
                count.applied, count.refused
            );
        }
        out
    }
}

/// The part of a digest the model's asset digest and Heartwood's are compared on at a height.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeightDigest {
    /// The height.
    pub height: u32,
    /// The hash of the `assets` section.
    pub assets: String,
    /// The hash of the `escrow` section.
    pub escrow: String,
    /// Every non-ROOT balance: `account:asset` to the amount.
    pub balances: BTreeMap<String, String>,
}

/// The differences between the model's digests and Heartwood's over a chain, one text each: a
/// height one side lacks, and for a height both have, the member that differs.
pub fn compare_heights(model: &[HeightDigest], node: &[HeightDigest]) -> Vec<String> {
    let mut out = Vec::new();
    if model.len() != node.len() {
        out.push(format!(
            "the model has {} heights and Heartwood {}",
            model.len(),
            node.len()
        ));
    }
    for (left, right) in model.iter().zip(node) {
        if left.height != right.height {
            out.push(format!(
                "height {} of the model against height {} of Heartwood",
                left.height, right.height
            ));
            continue;
        }
        let at = left.height;
        if left.assets != right.assets {
            out.push(format!("height {at}: the assets section differs"));
        }
        if left.escrow != right.escrow {
            out.push(format!("height {at}: the escrow section differs"));
        }
        if left.balances != right.balances {
            let keys: Vec<&String> = (left.balances.keys())
                .chain(right.balances.keys())
                .filter(|key| left.balances.get(*key) != right.balances.get(*key))
                .collect();
            out.push(format!(
                "height {at}: {} non-ROOT balances differ, the first {}",
                keys.len(),
                keys.first().map_or("", |key| key.as_str())
            ));
        }
    }
    out
}

/// The model's digest of a height in the form [`HeightDigest`] reads: the answer of the model's
/// `digest` op (`sections.assets`, `sections.escrow`) and its balances by account and asset.
pub fn digest_of(height: u32, answer: &Value, balances: &Value) -> HeightDigest {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let mut out = HeightDigest {
        height,
        assets: text(&answer["sections"]["assets"]),
        escrow: text(&answer["sections"]["escrow"]),
        balances: BTreeMap::new(),
    };
    if let Some(accounts) = balances.as_object() {
        for (account, assets) in accounts {
            for (asset, amount) in assets.as_object().into_iter().flatten() {
                out.balances
                    .insert(format!("{account}:{asset}"), text(amount));
            }
        }
    }
    out
}

/// A mix of asset transactions for one chain, steered by what the chain still lacks.
#[derive(Debug, Clone)]
pub struct Mix {
    draws: Gen,
    ac: u8,
    /// What has happened so far on the chain.
    pub tally: Tally,
}

impl Mix {
    /// The mix of chain `chain` of the milestone `ac` under `seed`.
    pub fn new(seed: u64, ac: u8, chain: u64) -> Mix {
        Mix {
            draws: Gen::new(
                seed,
                Class::ALL
                    .get(usize::from(ac).saturating_sub(1))
                    .copied()
                    .unwrap_or(Class::Assets),
                chain,
            ),
            ac,
            tally: Tally::default(),
        }
    }

    /// The state the chain's accounts start from, as the vectors' scenario steps.
    pub fn setup(&self) -> Vec<Value> {
        self.draws.setup()
    }

    /// Whether the chain has everything the judge asks of it.
    pub fn satisfied(&self) -> bool {
        self.tally.shortfalls(self.ac).is_empty()
    }

    /// The next transaction: the type that lacks the most, most of the time, else any.
    pub fn draw(&mut self) -> Option<Draw> {
        asset_ops::draw(self)
    }

    /// Learn from the model's answer to the draw: the tally and the generator's shadow.
    pub fn observe(&mut self, draw: &Draw, answer: &Value) {
        self.tally.record(draw.kind, answer["result"]["ok"] == true);
        self.draws.observe(draw, answer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tally(applied: u64, refused: u64) -> Tally {
        let mut tally = Tally::default();
        for kind in types_up_to(1) {
            for _ in 0..applied {
                tally.record(kind, true);
            }
            for _ in 0..refused {
                tally.record(kind, false);
            }
        }
        tally
    }

    #[test]
    fn the_judge_asks_five_applied_and_one_refused_of_every_type_the_milestones_add() {
        assert_eq!(types_added(1).len(), 7);
        assert_eq!(types_up_to(4).len(), 13);
        assert!(tally(5, 1).shortfalls(1).is_empty());
        let few = tally(4, 1).shortfalls(1);
        assert_eq!(few.len(), 7, "{few:?}");
        assert!(few[0].contains("4 applied, at least 5"), "{few:?}");
        let unrefused = tally(9, 0).shortfalls(1);
        assert_eq!(unrefused.len(), 7, "{unrefused:?}");
        // A chain of milestone 2 also owes the types of milestone 1 and its own.
        assert_eq!(tally(5, 1).shortfalls(2).len(), 4);
        assert!(Tally::default().render(1).contains("asset_exit"));
    }

    #[test]
    fn two_digests_are_compared_on_the_sections_and_the_non_root_balances() {
        let one = HeightDigest {
            height: 5,
            assets: "a".into(),
            escrow: "e".into(),
            balances: BTreeMap::from([("x:1".into(), "10".into())]),
        };
        assert!(compare_heights(std::slice::from_ref(&one), std::slice::from_ref(&one)).is_empty());
        let mut other = one.clone();
        other.assets = "b".into();
        other.balances.insert("x:1".into(), "11".into());
        let differences = compare_heights(std::slice::from_ref(&one), &[other]);
        assert_eq!(differences.len(), 2, "{differences:?}");
        assert!(differences[1].contains("the first x:1"), "{differences:?}");
        assert_eq!(compare_heights(std::slice::from_ref(&one), &[]).len(), 1);
    }

    #[test]
    fn a_run_needs_no_token_that_is_off_and_names_what_each_milestone_needs_of_the_node() {
        let one = plan(1);
        // The code and the hook of the producer are built: no token is off.
        assert!(one.is_empty(), "{one:?}");
        assert!(plan(4).is_empty());
        // What each milestone needs of the node is named even when it is on.
        assert!(needs(4).contains(&"rules-swap") && needs(3).contains(&"rules-htlc"));
        assert!(!needs(1).contains(&"rules-htlc"));
    }

    #[test]
    fn a_mix_is_steered_towards_the_types_it_lacks_and_ends_when_the_judge_is_satisfied() {
        let mut mix = Mix::new(5, 1, 0);
        assert!(!mix.satisfied());
        let draw = mix.draw().expect("a draw");
        assert!(
            types_added(1).contains(&draw.kind) || draw.kind == "transfer" || draw.kind == "burn"
        );
        // The model's answers decide: accept and refuse alternately; the mix reaches the minimums.
        let mut seen = 0;
        while !mix.satisfied() && seen < 4_000 {
            let Some(draw) = mix.draw() else { break };
            let ok = seen % 3 != 0;
            let answer = serde_json::json!({
                "result": if ok { serde_json::json!({ "ok": true }) } else { serde_json::json!({ "error": "x" }) },
            });
            mix.observe(&draw, &answer);
            seen += 1;
        }
        assert!(mix.satisfied(), "{}", mix.tally.render(1));
    }

    #[test]
    fn a_mix_of_a_later_milestone_draws_the_types_of_every_milestone_up_to_it() {
        let mut mix = Mix::new(8, 4, 0);
        let mut kinds = std::collections::BTreeSet::new();
        for step in 0..3_000 {
            let Some(draw) = mix.draw() else { break };
            kinds.insert(draw.kind);
            // A model that accepts a third of what it is given and opens a lock for each lock.
            let ok = step % 3 != 0;
            let mut answer = serde_json::json!({
                "result": if ok { serde_json::json!({ "ok": true }) } else { serde_json::json!({ "error": "x" }) },
            });
            if ok && matches!(draw.kind, "htlc_lock" | "time_lock_transfer") {
                answer["escrow_opened"] = serde_json::json!([format!("{:064x}", step)]);
            }
            mix.observe(&draw, &answer);
        }
        for kind in types_up_to(4) {
            assert!(kinds.contains(kind), "{kind} was never drawn: {kinds:?}");
        }
    }
}
